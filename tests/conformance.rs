//! Runs the shared AAuth response-signing test cases (stafordtituss/amep, interop/aauth-response-signing) against this verifier and policy.
//! The cases are not part of this repository: AAUTH_FIXTURES names the folder that holds expected.json, keys.json and fixtures/. Without
//! it this test does nothing. Run it with `node conformance.mjs <folder>`.
use base64::{engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64URL}, Engine};
use response_signer::chain::{verify_chain_with, KnownKey, Request, Response, SignedRequest};
use response_signer::{fields_profile, key_log, key_record};
use response_signer::fields::{param, parse_dictionary, Bare};
use response_signer::policy::{assess, assess_hidden, Assessment, Grant};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::{fs, path::Path};

fn text(v: &Value) -> &str { v.as_str().expect("a string") }

/// The results as JUnit XML, which is what CI test reporters read. One test case per compared result.
fn junit(results: &[(String, Option<String>)]) -> String {
    let esc = |s: &str| s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;");
    let failures = results.iter().filter(|(_, failure)| failure.is_some()).count();
    let mut out = format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<testsuites>\n<testsuite name=\"AAuth response-signing cases\" tests=\"{}\" failures=\"{failures}\" errors=\"0\" time=\"0\">\n", results.len());
    for (name, failure) in results {
        out += &format!("<testcase classname=\"aauth-response-signing\" name=\"{}\" time=\"0\"", esc(name));
        match failure {
            None => out += "/>\n",
            Some(why) => out += &format!("><failure message=\"{0}\">{0}</failure></testcase>\n", esc(why)),
        }
    }
    out + "</testsuite>\n</testsuites>\n"
}

fn headers_of(message: &Value) -> HashMap<String, String> {
    let mut out: HashMap<String, String> = HashMap::new();
    for pair in message["headers"].as_array().into_iter().flatten() {
        let (name, value) = (text(&pair[0]).to_lowercase(), text(&pair[1]));
        out.entry(name).and_modify(|have| { have.push_str(", "); have.push_str(value); }).or_insert_with(|| value.to_string());
    }
    out
}

/// The verifier explains itself in words; the cases compare reason codes. An unrecognised explanation is passed through, so it fails visibly.
fn code(headers: &HashMap<String, String>, why: &str) -> String {
    let has = |needles: &[&str]| needles.iter().any(|n| why.contains(n));
    if has(&["appears twice"]) { return "duplicate_label".into(); }
    if has(&["covered twice", "more than one outermost", "covers more than one signature", "there is a cycle", "outside the chain"]) { return "ambiguous_chain".into(); }
    if has(&["recorded no received digest", "has no AAuth-Received-Digest entry"]) { return "missing_received_digest".into(); }
    if has(&["does not end at the resource"]) { return "chain_does_not_end_at_the_resource".into(); }
    if has(&["has no Signature-Key"]) { return "unknown_key".into(); }
    // The request's own signature (section 3; 14a, 14b).
    if has(&["the request's content-digest does not match its body"]) { return "request_content_digest_mismatch".into(); }
    if has(&["the request's signature does not cover"]) { return "request_signature_incomplete".into(); }
    if why.starts_with("the request's ") || why.starts_with("the request has ") || why.starts_with("the request is signed by ") { return "request_signature_invalid".into(); }
    if let Some(label) = why.strip_suffix("'s signature does not match what it covers") {
        let inputs = parse_dictionary(&headers["signature-input"]).unwrap();
        let covered = inputs.iter().any(|m| m.items.iter().any(|i| i.value == Bare::Str("signature".into()) && param(&i.params, "req").is_none() && param(&i.params, "key") == Some(&Bare::Str(label.into()))));
        return if covered { "upstream_signature_invalid".into() } else { "signature_invalid".into() };
    }
    why.to_string()
}

fn published(jwks: &Value, kid: &str) -> Option<KnownKey> {
    jwks["keys"].as_array().unwrap().iter().find(|k| k["kid"] == kid).map(|k| KnownKey {
        id: kid.to_string(),
        public: B64URL.decode(text(&k["x"])).unwrap().try_into().unwrap(),
        resource: k["roles"].as_array().is_some_and(|roles| roles.iter().any(|r| r == "resource")),
    })
}

fn assessment(found: Assessment) -> Value {
    let (mut out, changed) = match found {
        Assessment::Permit { changed } => (json!({ "decision": "permit" }), changed),
        Assessment::Refuse { reason, changed } => (json!({ "decision": "refuse", "reason": reason }), changed),
        Assessment::Indeterminate(reason) => (json!({ "decision": "indeterminate", "reason": reason }), None),
    };
    if let Some(changed) = changed { out["changed"] = json!(changed); }
    out
}

fn grants_of(fixture: &Value) -> Vec<Grant> {
    fixture["policy"]["authorizations"].as_array().into_iter().flatten().map(|a| Grant {
        kid: text(&a["keyid"]).into(), may: text(&a["may"]).into(), fields: a["fields"].as_array().unwrap().iter().map(|f| text(f).to_string()).collect(),
    }).collect()
}

/// Every finding for one case, in the shape expected.json uses.
/// The logs whose tree heads are trusted (logs.json, from 13e), as `key_log` takes them.
fn logs_of(logs: &Value) -> Vec<key_log::Log> {
    logs["logs"].as_array().into_iter().flatten().map(|l| key_log::Log {
        id: text(&l["log_id"]).to_string(),
        public: B64URL.decode(text(&l["jwk"]["x"])).unwrap().try_into().unwrap(),
    }).collect()
}

/// The created time of the response signature made with `kid`.
fn created_by(headers: &HashMap<String, String>, kid: &str) -> Option<i64> {
    parse_dictionary(headers.get("signature-input")?).ok()?.iter()
        .find(|m| param(&m.params, "keyid") == Some(&Bare::Str(kid.into())))
        .and_then(|m| match param(&m.params, "created") { Some(Bare::Int(t)) => Some(*t), _ => None })
}


fn run(fixture: &Value, jwks: &Value, logs: &[key_log::Log], off: key_log::Off) -> Value {
    let headers = headers_of(&fixture["response"]);
    let request_headers = headers_of(&fixture["request"]);
    let body = B64.decode(text(&fixture["response"]["body_b64"])).unwrap();
    let response = Response { status: fixture["response"]["status"].as_u64().unwrap() as u16, headers: &headers, body: &body };

    // A key that is no longer published can come from what the agent stored with the signature, if anything.
    let record = &fixture["key_record"];
    let mut stored = None;
    if let Some(kid) = record["kid"].as_str().filter(|kid| published(jwks, kid).is_none()) {
        let found = if record.get("log_receipt").is_some() && record.get("jwk").is_none() {
            let created = created_by(&headers, kid).unwrap_or(i64::MAX);
            key_log::resolve(kid, record, &fixture["log_audit"], created, logs, off).map(|key| (key, key_record::Source::TransparencyLog))
        } else {
            key_record::resolve(kid, record)
        };
        match found {
            Ok(found) => stored = Some(found),
            Err(reason) => return json!({ "verified": false, "reason": reason }),
        }
    }
    let source = stored.as_ref().map(|(_, source)| source.code());
    let keys = |kid: &str| published(jwks, kid).or_else(|| stored.as_ref().filter(|(key, _)| key.id == kid).map(|(key, _)| KnownKey { id: key.id.clone(), public: key.public, resource: key.resource }));
    let agent = |kid: &str| published(jwks, kid);
    let request_body = fixture["request"]["body_b64"].as_str().map(|b| B64.decode(b).unwrap()).unwrap_or_default();
    let signed = match (request_headers.get("signature-input"), request_headers.get("signature")) {
        (Some(input), Some(signature)) => Some(SignedRequest { signature_input: input, signature, content_digest: request_headers.get("content-digest").map(String::as_str), body: &request_body, keys: &agent }),
        _ => None,
    };
    let request = Request { method: text(&fixture["request"]["method"]), authority: "", path: "", signature: None, target_uri: fixture["request"]["target_uri"].as_str(), signed };
    // The cases carry a fixed signing time, so their age is not what is being tested.
    let now = i64::MAX - 120;

    if fixture["profile"] == "field-digests" {
        return match fields_profile::verify(&response, &request, &keys, now, None) {
            Ok(ok) => json!({ "field_digests": { "verified": true, "hidden": ok.hidden }, "policy": assessment(assess_hidden(&ok.chain, &ok.hidden, &grants_of(fixture))) }),
            Err(no) => {
                let mut found = json!({ "verified": false, "reason": no.reason });
                if !no.fields.is_empty() { found["fields"] = json!(no.fields); }
                json!({ "field_digests": found })
            }
        };
    }

    let (mut found, chain) = match verify_chain_with(&response, &request, &|_, _| None, &|_, _| None, &keys, now, None) {
        Ok(chain) => {
            let mut out = json!({ "verified": true, "chain": chain.hops.iter().rev().map(|h| h.label.clone()).collect::<Vec<_>>() });
            let mods: serde_json::Map<String, Value> = chain.hops.iter().filter_map(|h| h.mod_class.as_ref().map(|m| (h.label.clone(), Value::String(m.clone())))).collect();
            if !mods.is_empty() { out["mods"] = Value::Object(mods); }
            (out, Some(chain))
        }
        Err(why) => (json!({ "verified": false, "reason": code(&headers, &why) }), None),
    };
    if let Some(source) = source { if chain.is_some() { found["key_source"] = json!(source); } }
    if fixture.get("policy").is_none() { return found; }
    let decision = match &chain {
        None => json!({ "decision": "refuse", "reason": "signature_chain_not_verified" }),
        Some(chain) => {
            let received = fixture["received_body_b64"].as_str().map(|b| B64.decode(b).unwrap());
            let stated = [text(&fixture["redaction"]["field"]).to_string()];
            let require = fixture["policy"]["require_independent_verification"] == true;
            assessment(assess(chain, text(&fixture["redaction"]["signer"]), received.as_deref(), &body, &stated, &grants_of(fixture), require))
        }
    };
    json!({ "signature_chain": found, "policy": decision })
}

#[test]
fn the_shared_aauth_response_signing_cases() {
    let Ok(dir) = std::env::var("AAUTH_FIXTURES") else { println!("AAUTH_FIXTURES is not set: the shared cases were not run"); return };
    let dir = Path::new(&dir);
    let read = |path: &Path| -> Value { serde_json::from_slice(&fs::read(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))).unwrap() };
    let (expected, jwks) = (read(&dir.join("expected.json")), read(&dir.join("keys.json")));
    // logs.json came with the transparency-log cases (13e-13i); an older folder has none.
    let logs = if dir.join("logs.json").exists() { logs_of(&read(&dir.join("logs.json"))) } else { Vec::new() };
    let mut results: Vec<(String, Option<String>)> = Vec::new();
    let mut report = |name: &str, got: &Value, want: &Value| {
        let ok = got == want;
        results.push((name.to_string(), (!ok).then(|| format!("expected {want}, got {got}"))));
        println!("{} {name:52} {got}{}", if ok { "ok  " } else { "FAIL" }, if ok { String::new() } else { format!("   expected {want}") });
    };
    for (name, want) in expected.as_object().unwrap() {
        let fixture = read(&dir.join("fixtures").join(format!("{name}.json")));
        let found = run(&fixture, &jwks, &logs, key_log::Off::default());
        // A case with several findings (the signatures, then the policy) is reported as one result for each.
        let parts: Vec<&String> = want.as_object().unwrap().keys().filter(|k| ["signature_chain", "field_digests", "policy"].contains(&k.as_str())).collect();
        if parts.is_empty() { report(name, &found, want); continue; }
        for part in parts { report(&format!("{name} {part}"), &found[part.as_str()], &want[part.as_str()]); }
    }
    let (total, failed) = (results.len(), results.iter().filter(|(_, failure)| failure.is_some()).count());
    if let Ok(path) = std::env::var("AAUTH_JUNIT") { fs::write(&path, junit(&results)).unwrap_or_else(|e| panic!("{path}: {e}")); }
    println!("\n{} of {total} results as expected", total - failed);
    assert_eq!(failed, 0, "{failed} of {total} results differ from expected.json");
}

/// Negative controls for the transparency-log cases, as in the suite's controls.json: each failing case verifies with its one rule
/// off, or with 13e's receipt put back, so each fails on its own rule.
#[test]
fn the_transparency_log_cases_each_fail_on_their_own_rule() {
    let Ok(dir) = std::env::var("AAUTH_FIXTURES") else { return };
    let dir = Path::new(&dir);
    if !dir.join("logs.json").exists() { println!("no logs.json: the transparency-log cases were not run"); return; }
    let read = |path: &Path| -> Value { serde_json::from_slice(&fs::read(path).unwrap()).unwrap() };
    let case = |name: &str| read(&dir.join("fixtures").join(format!("{name}.json")));
    let (jwks, logs) = (read(&dir.join("keys.json")), logs_of(&read(&dir.join("logs.json"))));
    let verified = json!({ "verified": true, "chain": ["res"], "key_source": "transparency_log" });
    let off = key_log::Off::default();
    let mut swapped = case("13f-transparency-log-key-not-in-logged-set");
    swapped["key_record"] = case("13e-transparency-log-receipt-verifies")["key_record"].clone();
    assert_eq!(run(&swapped, &jwks, &logs, off), verified, "13f with 13e's receipt");
    assert_eq!(run(&case("13g-transparency-log-key-logged-after-signature"), &jwks, &logs, key_log::Off { logged_before_signature: true, ..off }), verified, "13g");
    assert_eq!(run(&case("13h-transparency-log-consistency-proof-fails"), &jwks, &logs, key_log::Off { consistency: true, ..off }), verified, "13h");
    assert_eq!(run(&case("13i-transparency-log-receipt-invalid"), &jwks, &logs, key_log::Off { receipt: true, ..off }), verified, "13i");
}
