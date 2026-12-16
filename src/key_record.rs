//! The key an agent stored with a signature, for checking the signature after the resource has rotated that key out of its published set.
//! Either the JWK as it was fetched, or its RFC 7638 thumbprint together with keys from some source of past keys, which are only
//! believed if they match the thumbprint.
//!
//! The record is the agent's own account of what it fetched. It shows which key signed, not that the resource published that key.
use crate::chain::KnownKey;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64URL, Engine};
use serde_json::Value;
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Source {
    StoredJwk,
    PastKeys,
    /// From a transparency log's receipt for a key set version that holds the key (see `key_log`).
    TransparencyLog,
}

impl Source {
    pub fn code(self) -> &'static str {
        match self { Source::StoredJwk => "stored_jwk", Source::PastKeys => "past_keys", Source::TransparencyLog => "transparency_log" }
    }
}

fn known(jwk: &Value, kid: &str) -> Option<KnownKey> {
    if jwk["kty"] != "OKP" || jwk["crv"] != "Ed25519" || jwk["kid"] != kid { return None; }
    Some(KnownKey {
        id: kid.to_string(),
        public: B64URL.decode(jwk["x"].as_str()?).ok()?.try_into().ok()?,
        resource: jwk["roles"].as_array().is_some_and(|roles| roles.iter().any(|r| r == "resource")),
    })
}

/// The RFC 7638 thumbprint of an Ed25519 public key.
pub fn thumbprint(public: &[u8; 32]) -> String {
    B64URL.encode(Sha256::digest(format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{}"}}"#, B64URL.encode(public))))
}

/// The key to check a signature by `kid` with, from what was stored. Ask only when `kid` is not among the resource's current keys.
pub fn resolve(kid: &str, record: &Value) -> Result<(KnownKey, Source), &'static str> {
    if record["kid"] != kid { return Err("unknown_key"); }
    let stored_print = record["jkt"].as_str();
    if let Some(key) = known(&record["jwk"], kid) {
        if stored_print.is_some_and(|jkt| jkt != thumbprint(&key.public)) { return Err("stored_thumbprint_mismatch"); }
        return Ok((key, Source::StoredJwk));
    }
    let Some(jkt) = stored_print else { return Err("unknown_key") };
    let candidates: Vec<KnownKey> = record["past_keys"].as_array().into_iter().flatten().filter_map(|jwk| known(jwk, kid)).collect();
    if candidates.is_empty() { return Err("unknown_key"); }
    candidates.into_iter().find(|key| thumbprint(&key.public) == jkt).map(|key| (key, Source::PastKeys)).ok_or("stored_thumbprint_mismatch")
}
