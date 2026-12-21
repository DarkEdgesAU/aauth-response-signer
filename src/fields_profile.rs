//! Responses signed with one salted digest per field, so an intermediary can hide a field without re-hashing the body. The resource signs
//! `AAuth-Field-Digests`; a re-signer leaves out the value and salt of each field it hides and signs `AAuth-Hidden`; `AAuth-Field-Salts`
//! is not signed.
//!
//! A field's digest is SHA-256 over its salt, its JSON pointer and its value as compact JSON, in that order. Only top-level fields of a
//! JSON object are supported.
use crate::chain::{self, Chain, KeyidKeys, Profile, Request, Response};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde::de::{DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fmt;

#[derive(Debug, PartialEq)]
pub struct Verified {
    pub chain: Chain,
    /// JSON pointers of the fields a re-signer hid, each declared by it and marked hideable by the resource.
    pub hidden: Vec<String>,
    /// Which signer declared what, when AAuth-Hidden is keyed by signer label; empty for the single header.
    pub hidden_by: Vec<(String, Vec<String>)>,
}

#[derive(Debug, PartialEq)]
pub struct Refused {
    pub reason: String,
    pub fields: Vec<String>,
}

fn refuse<T>(reason: impl Into<String>, mut fields: Vec<String>) -> Result<T, Refused> {
    fields.sort();
    Err(Refused { reason: reason.into(), fields })
}

/// The JSON pointers of member names that occur more than once in one object, at any depth, sorted and each once. The body is not
/// covered by a digest here, and parsers disagree about which of two values wins, so a second `"total"` could show one reader the signed
/// value and another reader something else. `Err` when the body is not JSON at all.
pub fn duplicate_members(body: &[u8]) -> Result<Vec<String>, serde_json::Error> {
    let mut found = Vec::new();
    let mut de = serde_json::Deserializer::from_slice(body);
    Walk { path: String::new(), found: &mut found }.deserialize(&mut de)?;
    de.end()?;
    found.sort();
    found.dedup();
    Ok(found)
}

fn pointer(key: &str) -> String { format!("/{}", key.replace('~', "~0").replace('/', "~1")) }

/// One value of the body, at `path`. Adds to `found` the pointer of each member name its objects repeat, and walks into every value.
struct Walk<'f> {
    path: String,
    found: &'f mut Vec<String>,
}

impl<'de, 'f> DeserializeSeed<'de> for Walk<'f> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> { d.deserialize_any(self) }
}

impl<'de, 'f> Visitor<'de> for Walk<'f> {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result { f.write_str("JSON") }
    fn visit_bool<E>(self, _: bool) -> Result<(), E> { Ok(()) }
    fn visit_i64<E>(self, _: i64) -> Result<(), E> { Ok(()) }
    fn visit_u64<E>(self, _: u64) -> Result<(), E> { Ok(()) }
    fn visit_f64<E>(self, _: f64) -> Result<(), E> { Ok(()) }
    fn visit_str<E>(self, _: &str) -> Result<(), E> { Ok(()) }
    fn visit_unit<E>(self) -> Result<(), E> { Ok(()) }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        let mut index = 0usize;
        while seq.next_element_seed(Walk { path: format!("{}/{index}", self.path), found: &mut *self.found })?.is_some() { index += 1; }
        Ok(())
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let mut seen = HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            let path = format!("{}{}", self.path, pointer(&key));
            if !seen.insert(key) { self.found.push(path.clone()); }
            map.next_value_seed(Walk { path, found: &mut *self.found })?;
        }
        Ok(())
    }
}

fn header_json(response: &Response, name: &str) -> Option<Value> {
    serde_json::from_slice(&B64.decode(response.headers.get(name)?.trim()).ok()?).ok()
}

/// Verifies the signatures and then the body against the signed field digests. There is deliberately no way to get the chain without
/// the field check, because the signatures alone say nothing about the body.
pub fn verify(response: &Response, request: &Request, keys: KeyidKeys, now: i64, max_age: Option<i64>) -> Result<Verified, Refused> {
    let chain = match chain::verify(Profile::Fields, response, request, &|_, _| None, &|_, _| None, keys, now, max_age) {
        Ok(chain) => chain,
        Err(why) => return refuse(why, vec![]),
    };
    let Some(Value::Object(digests)) = header_json(response, "aauth-field-digests") else { return refuse("field_digests_unreadable", vec![]) };
    let Some(Value::Object(salts)) = header_json(response, "aauth-field-salts") else { return refuse("field_salts_unreadable", vec![]) };
    let hidden_by = match chain::hidden_by_signer(response) {
        Ok(found) => found,
        Err(_) => return refuse("hidden_list_unreadable", vec![]),
    };
    let declared: Vec<String> = if let Some(by) = &hidden_by {
        by.iter().flat_map(|(_, fields)| fields.clone()).collect()
    } else if response.headers.contains_key("aauth-hidden") {
        match header_json(response, "aauth-hidden").and_then(|v| serde_json::from_value(v).ok()) { Some(list) => list, None => return refuse("hidden_list_unreadable", vec![]) }
    } else {
        vec![]
    };
    // Before any digest is compared: which value a repeated name has depends on the parser.
    match duplicate_members(response.body) {
        Ok(repeated) if !repeated.is_empty() => return refuse("duplicate_member_name", repeated),
        Ok(_) => {}
        Err(_) => return refuse("body_not_an_object", vec![]),
    }
    let Ok(Value::Object(body)) = serde_json::from_slice::<Value>(response.body) else { return refuse("body_not_an_object", vec![]) };
    let body: Vec<(String, Value)> = body.into_iter().map(|(k, v)| (pointer(&k), v)).collect();

    let unsigned: Vec<String> = body.iter().filter(|(p, _)| !digests.contains_key(p)).map(|(p, _)| p.clone()).collect();
    if !unsigned.is_empty() { return refuse("field_not_signed", unsigned); }

    let mut mismatched = vec![];
    for (pointer, value) in &body {
        let matches = salts.get(pointer).and_then(Value::as_str).and_then(|s| B64.decode(s).ok()).is_some_and(|salt| {
            let mut hash = Sha256::new();
            hash.update(&salt);
            hash.update(pointer.as_bytes());
            hash.update(value.to_string().as_bytes());
            digests[pointer]["digest"].as_str() == Some(B64.encode(hash.finalize()).as_str())
        });
        if !matches { mismatched.push(pointer.clone()); }
    }
    if !mismatched.is_empty() { return refuse("field_value_mismatch", mismatched); }

    let missing: Vec<String> = digests.keys().filter(|p| !body.iter().any(|(have, _)| have == *p)).cloned().collect();
    let fixed: Vec<String> = missing.iter().filter(|p| digests[*p]["hideable"] != Value::Bool(true)).cloned().collect();
    if !fixed.is_empty() { return refuse("field_not_hideable", fixed); }
    let undeclared: Vec<String> = missing.iter().filter(|p| !declared.contains(p)).cloned().collect();
    if !undeclared.is_empty() { return refuse("hidden_field_not_declared", undeclared); }

    let mut hidden = missing;
    hidden.sort();
    Ok(Verified { chain, hidden, hidden_by: hidden_by.unwrap_or_default() })
}
