//! A transparency log for a resource's key sets, so a stored thumbprint can be checked against what the resource had published
//! when it signed, not only against a source of past keys that the resource could rewrite later.
//!
//! The resource appends each version of its key set to an append-only Merkle log (RFC 9162 hashing) and the agent keeps, with the
//! signature, the key's thumbprint and the log's receipt: the logged entry, its inclusion proof and the log's signed tree head. An
//! auditor can bring a tree head it saw earlier and the log's consistency proof to the receipt's tree head, which shows the log was
//! not rewritten in between. The log format is left to profiles; this follows the simulated log in the shared test cases (13e-13i),
//! where entries and tree heads travel as the exact bytes that were hashed or signed.
use crate::chain::KnownKey;
use crate::key_record::thumbprint;
use base64::{engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64URL}, Engine};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// A log the verifier trusts: its id and its tree-head signing key.
pub struct Log {
    pub id: String,
    pub public: [u8; 32],
}

fn h(parts: &[&[u8]]) -> [u8; 32] {
    let mut d = Sha256::new();
    for p in parts { d.update(p); }
    d.finalize().into()
}

/// RFC 9162 2.1.1: the hash of one leaf entry.
pub fn leaf_hash(entry: &[u8]) -> [u8; 32] { h(&[&[0u8], entry]) }

fn node(l: &[u8; 32], r: &[u8; 32]) -> [u8; 32] { h(&[&[1u8], l, r]) }

/// RFC 9162 2.1.3.2: does `path` lead from the leaf at `index` to `root` in a tree of `size` leaves?
pub fn verify_inclusion(index: u64, size: u64, leaf: [u8; 32], path: &[[u8; 32]], root: &[u8; 32]) -> bool {
    if index >= size { return false; }
    let (mut fnn, mut snn, mut r) = (index, size - 1, leaf);
    for p in path {
        if snn == 0 { return false; }
        if fnn & 1 == 1 || fnn == snn {
            r = node(p, &r);
            if fnn & 1 == 0 {
                while fnn & 1 == 0 && fnn != 0 { fnn >>= 1; snn >>= 1; }
            }
        } else {
            r = node(&r, p);
        }
        fnn >>= 1;
        snn >>= 1;
    }
    snn == 0 && &r == root
}

/// RFC 9162 2.1.4.2: does `path` show the tree of `first` leaves (root `first_root`) is a prefix of the tree of `second` leaves?
pub fn verify_consistency(first: u64, second: u64, first_root: &[u8; 32], second_root: &[u8; 32], path: &[[u8; 32]]) -> bool {
    if first == 0 || first > second { return false; }
    if first == second { return path.is_empty() && first_root == second_root; }
    let mut path: Vec<[u8; 32]> = path.to_vec();
    if first.is_power_of_two() { path.insert(0, *first_root); }
    let Some((head, rest)) = path.split_first() else { return false };
    let (mut fnn, mut snn) = (first - 1, second - 1);
    while fnn & 1 == 1 { fnn >>= 1; snn >>= 1; }
    let (mut fr, mut sr) = (*head, *head);
    for c in rest {
        if snn == 0 { return false; }
        if fnn & 1 == 1 || fnn == snn {
            fr = node(c, &fr);
            sr = node(c, &sr);
            if fnn & 1 == 0 {
                while fnn & 1 == 0 && fnn != 0 { fnn >>= 1; snn >>= 1; }
            }
        } else {
            sr = node(&sr, c);
        }
        fnn >>= 1;
        snn >>= 1;
    }
    &fr == first_root && &sr == second_root && snn == 0
}

/// Rules that can be switched off, for negative controls only.
#[derive(Default, Clone, Copy)]
pub struct Off {
    pub receipt: bool,
    pub consistency: bool,
    pub logged_before_signature: bool,
}

struct Head { log_id: String, size: u64, root: [u8; 32] }

fn bytes(v: &Value) -> Option<Vec<u8>> { B64.decode(v.as_str()?).ok() }
fn hash(v: &Value) -> Option<[u8; 32]> { bytes(v)?.try_into().ok() }
fn hashes(v: &Value) -> Option<Vec<[u8; 32]>> { v.as_array()?.iter().map(hash).collect() }

/// A tree head, if `signature` over its exact bytes verifies with `log`'s key (or the check is off).
fn head(raw: &Value, signature: &Value, log: &Log, check: bool) -> Option<Head> {
    let raw = bytes(raw)?;
    if check {
        let sig = Signature::from_slice(&bytes(signature)?).ok()?;
        VerifyingKey::from_bytes(&log.public).ok()?.verify(&raw, &sig).ok()?;
    }
    let th: Value = serde_json::from_slice(&raw).ok()?;
    Some(Head { log_id: th["log_id"].as_str()?.to_string(), size: th["tree_size"].as_u64()?, root: hash(&th["root_hash"])? })
}

/// The key for `kid` from the agent's `record` (kid, jkt, log_receipt) and the auditor's `audit` (checkpoint and consistency
/// proof, if any), for a signature made at `created`. Errors are the shared cases' reason codes.
pub fn resolve(kid: &str, record: &Value, audit: &Value, created: i64, logs: &[Log], off: Off) -> Result<KnownKey, &'static str> {
    const RECEIPT: &str = "log_receipt_invalid";
    const CONSISTENCY: &str = "log_consistency_failed";
    if record["kid"] != kid { return Err("unknown_key"); }
    let Some(jkt) = record["jkt"].as_str() else { return Err("unknown_key") };
    let receipt = &record["log_receipt"];
    let log = logs.iter().find(|l| receipt["log_id"] == l.id.as_str()).ok_or(RECEIPT)?;
    let entry = bytes(&receipt["leaf_b64"]).ok_or(RECEIPT)?;

    // The receipt: the tree head is the log's, and the entry is in it.
    let tree = head(&receipt["tree_head_b64"], &receipt["tree_head_signature"], log, !off.receipt).ok_or(RECEIPT)?;
    if tree.log_id != log.id { return Err(RECEIPT); }
    if !off.receipt {
        let index = receipt["leaf_index"].as_u64().ok_or(RECEIPT)?;
        let path = hashes(&receipt["inclusion_path"]).ok_or(RECEIPT)?;
        if !verify_inclusion(index, tree.size, leaf_hash(&entry), &path, &tree.root) { return Err(RECEIPT); }
    }

    // The auditor's earlier view of the log: the receipt's tree head must extend it.
    if !audit.is_null() && !off.consistency {
        let seen = head(&audit["checkpoint_b64"], &audit["checkpoint_signature"], log, true).ok_or(CONSISTENCY)?;
        let path = hashes(&audit["consistency_path"]).ok_or(CONSISTENCY)?;
        if seen.log_id != log.id || !verify_consistency(seen.size, tree.size, &seen.root, &tree.root, &path) { return Err(CONSISTENCY); }
    }

    // The logged key set holds the stored key, and was logged no later than the signature.
    let entry: Value = serde_json::from_slice(&entry).map_err(|_| RECEIPT)?;
    let key = entry["key_set"]["keys"].as_array().into_iter().flatten()
        .filter(|k| k["kid"] == kid && k["kty"] == "OKP" && k["crv"] == "Ed25519")
        .filter_map(|k| Some((B64URL.decode(k["x"].as_str()?).ok()?.try_into().ok()?, k)))
        .find(|(public, _): &([u8; 32], &Value)| thumbprint(public) == jkt)
        .ok_or("key_not_in_logged_key_set")?;
    let logged_at = entry["logged_at"].as_i64().ok_or(RECEIPT)?;
    if !off.logged_before_signature && logged_at > created { return Err("key_logged_after_signature"); }
    Ok(KnownKey { id: kid.to_string(), public: key.0, resource: key.1["roles"].as_array().is_some_and(|r| r.iter().any(|r| r == "resource")) })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mth(leaves: &[Vec<u8>]) -> [u8; 32] {
        match leaves.len() {
            0 => h(&[]),
            1 => leaf_hash(&leaves[0]),
            n => { let k = 1 << (63 - (n as u64 - 1).leading_zeros()); node(&mth(&leaves[..k]), &mth(&leaves[k..])) }
        }
    }
    fn inclusion(m: usize, leaves: &[Vec<u8>]) -> Vec<[u8; 32]> {
        if leaves.len() <= 1 { return vec![]; }
        let k = 1 << (63 - (leaves.len() as u64 - 1).leading_zeros());
        if m < k { [inclusion(m, &leaves[..k]), vec![mth(&leaves[k..])]].concat() } else { [inclusion(m - k, &leaves[k..]), vec![mth(&leaves[..k])]].concat() }
    }
    fn consistency(m: usize, leaves: &[Vec<u8>], whole: bool) -> Vec<[u8; 32]> {
        if m == leaves.len() { return if whole { vec![] } else { vec![mth(leaves)] }; }
        let k = 1 << (63 - (leaves.len() as u64 - 1).leading_zeros());
        if m <= k { [consistency(m, &leaves[..k], whole), vec![mth(&leaves[k..])]].concat() } else { [consistency(m - k, &leaves[k..], false), vec![mth(&leaves[..k])]].concat() }
    }

    #[test]
    fn every_inclusion_and_consistency_proof_up_to_nine_leaves_verifies() {
        let leaves: Vec<Vec<u8>> = (0..9u8).map(|i| vec![i; 3]).collect();
        for n in 1..=leaves.len() {
            let root = mth(&leaves[..n]);
            for m in 0..n {
                assert!(verify_inclusion(m as u64, n as u64, leaf_hash(&leaves[m]), &inclusion(m, &leaves[..n]), &root), "inclusion {m} of {n}");
                assert!(!verify_inclusion(m as u64, n as u64, leaf_hash(b"other"), &inclusion(m, &leaves[..n]), &root), "wrong leaf {m} of {n}");
            }
            for m in 1..=n {
                assert!(verify_consistency(m as u64, n as u64, &mth(&leaves[..m]), &root, &consistency(m, &leaves[..n], true)), "consistency {m} to {n}");
            }
        }
    }

    #[test]
    fn a_rewritten_history_is_not_consistent_with_an_earlier_view() {
        let honest: Vec<Vec<u8>> = (0..3u8).map(|i| vec![i]).collect();
        let mut forked = honest.clone();
        forked[0] = vec![9];
        assert!(!verify_consistency(2, 3, &mth(&honest[..2]), &mth(&forked), &consistency(2, &forked, true)));
    }
}
