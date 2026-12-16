//! Responses in the shape of the shared AAuth test cases (keys by `keyid`, no Signature-Key, the request bound by `@target-uri`), and the
//! third proxy example: a change that is signed, verifies, and is not permitted. Keys are made here from fixed test seeds.
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ed25519_dalek::{Signer, SigningKey};
use response_signer::chain::{verify_chain, verify_chain_with, Chain, KnownKey, Request, Response};
use response_signer::policy::{decide, Decision, Evidence, Grant};
use response_signer::sign::content_digest;
use std::collections::HashMap;

const URI: &str = "https://api.shop.example/orders/42";
const ORIGINAL: &str = r#"{"order":"42","card":"4111-1111-1111-1111","total":"126.00"}"#;

fn key(seed: u8) -> SigningKey { SigningKey::from_bytes(&[seed; 32]) }
fn known(kid: &str) -> Option<KnownKey> {
    let (seed, resource) = match kid { "resource-1" => (1, true), "gw-1" => (2, false), _ => return None };
    Some(KnownKey { id: kid.into(), public: key(seed).verifying_key().to_bytes(), resource })
}

/// The origin signs ORIGINAL with `origin_kid`, then gw-1 re-signs `body` declaring `class`.
fn through_proxy(origin_kid: &str, origin_seed: u8, body: &str, class: &str) -> HashMap<String, String> {
    let received = content_digest(ORIGINAL.as_bytes());
    let res_params = format!(r#"("@status" "content-type" "content-digest" "@method";req "@target-uri";req);created=100;keyid="{origin_kid}";alg="ed25519""#);
    let res_base = format!("\"@status\": 200\n\"content-type\": application/json\n\"content-digest\": {received}\n\"@method\";req: GET\n\"@target-uri\";req: {URI}\n\"@signature-params\": {res_params}");
    let res = format!(":{}:", B64.encode(key(origin_seed).sign(res_base.as_bytes()).to_bytes()));
    let own = content_digest(body.as_bytes());
    let entry = format!("\"{received}\";mod={class}");
    let gw_params = r#"("signature";key="res" "aauth-received-digest";key="gw" "content-digest" "content-type" "@status");created=100;keyid="gw-1";alg="ed25519""#;
    let gw_base = format!("\"signature\";key=\"res\": {res}\n\"aauth-received-digest\";key=\"gw\": {entry}\n\"content-digest\": {own}\n\"content-type\": application/json\n\"@status\": 200\n\"@signature-params\": {gw_params}");
    let gw = format!(":{}:", B64.encode(key(2).sign(gw_base.as_bytes()).to_bytes()));
    HashMap::from([
        ("content-type".to_string(), "application/json".to_string()),
        ("content-digest".to_string(), own),
        ("signature-input".to_string(), format!("res={res_params}, gw={gw_params}")),
        ("signature".to_string(), format!("res={res}, gw={gw}")),
        ("aauth-received-digest".to_string(), format!("gw={entry}")),
    ])
}

fn verify(headers: &HashMap<String, String>, body: &str, uri: &str) -> Result<Chain, String> {
    let request = Request { method: "GET", authority: "", path: "", signature: None, target_uri: Some(uri), signed: None };
    verify_chain_with(&Response { status: 200, headers, body: body.as_bytes() }, &request, &|_, _| None, &|_, _| None, &known, 100, Some(300))
}

#[test]
fn keys_are_found_by_keyid_and_the_request_is_bound_by_its_target_uri() {
    let chain = verify(&through_proxy("resource-1", 1, ORIGINAL, "none"), ORIGINAL, URI).unwrap();
    assert_eq!(chain.hops.iter().map(|h| h.label.as_str()).collect::<Vec<_>>(), ["res", "gw"]);
}

#[test]
fn a_response_to_another_request_does_not_verify() {
    let error = verify(&through_proxy("resource-1", 1, ORIGINAL, "none"), ORIGINAL, "https://api.shop.example/orders/43").unwrap_err();
    assert!(error.contains("res's signature does not match"), "{error}");
}

#[test]
fn an_intermediary_key_cannot_stand_for_the_resource() {
    let error = verify(&through_proxy("gw-1", 2, ORIGINAL, "none"), ORIGINAL, URI).unwrap_err();
    assert!(error.contains("does not end at the resource"), "{error}");
}

#[test]
fn an_unknown_keyid_fails_closed() {
    let error = verify(&through_proxy("nobody", 9, ORIGINAL, "none"), ORIGINAL, URI).unwrap_err();
    assert!(error.contains("has no Signature-Key"), "{error}");
}

#[test]
fn a_signature_key_header_is_never_bypassed_by_a_keyid() {
    let mut headers = through_proxy("resource-1", 1, ORIGINAL, "none");
    headers.insert("signature-key".into(), r#"other=jwks_uri;id="x";kid="y""#.into());
    assert!(verify(&headers, ORIGINAL, URI).unwrap_err().contains("has no Signature-Key"));
}

#[test]
fn nothing_is_found_by_keyid_unless_the_caller_asks_for_it() {
    let headers = through_proxy("resource-1", 1, ORIGINAL, "none");
    let request = Request { method: "GET", authority: "", path: "", signature: None, target_uri: Some(URI), signed: None };
    let error = verify_chain(&Response { status: 200, headers: &headers, body: ORIGINAL.as_bytes() }, &request, &|_, _| None, &|_, _| None, 100, Some(300)).unwrap_err();
    assert!(error.contains("has no Signature-Key"), "{error}");
}

// ── Example 3: the signatures verify every time; only the policy answer changes ──

fn may_redact(fields: &[&str]) -> Vec<Grant> { vec![Grant { kid: "gw-1".into(), may: "redact".into(), fields: fields.iter().map(|f| f.to_string()).collect() }] }
fn judged(body: &str, class: &str, grants: &[Grant]) -> Decision {
    let chain = verify(&through_proxy("resource-1", 1, body, class), body, URI).expect("the chain verifies");
    decide(&chain, "gw", Evidence::Original { received: ORIGINAL.as_bytes(), produced: body.as_bytes() }, grants)
}

const MASKED: &str = r#"{"order":"42","card":"****-1111","total":"126.00"}"#;

#[test]
fn a_permitted_redaction_is_permitted() {
    assert_eq!(judged(MASKED, "redact", &may_redact(&["/card"])), Decision::Permit);
    assert_eq!(judged(r#"{"order":"42","total":"126.00"}"#, "redact", &may_redact(&["/card"])), Decision::Permit);
}

#[test]
fn the_same_redaction_is_refused_when_only_another_field_may_be_redacted() {
    assert_eq!(judged(MASKED, "redact", &may_redact(&["/total"])), Decision::Refuse("redaction_not_authorized"));
}

#[test]
fn a_changed_value_called_a_redaction_is_refused() {
    let lie = r#"{"order":"42","card":"4111-1111-1111-1111","total":"999999"}"#;
    assert_eq!(judged(lie, "redact", &may_redact(&["/card"])), Decision::Refuse("redaction_not_authorized"));
}

#[test]
fn a_permitted_redaction_does_not_carry_a_second_change_with_it() {
    let lie = r#"{"order":"42","card":"****-1111","total":"999999"}"#;
    assert_eq!(judged(lie, "redact", &may_redact(&["/card"])), Decision::Refuse("redaction_not_authorized"));
}

#[test]
fn an_added_field_is_never_a_redaction() {
    let lie = r#"{"order":"42","card":"4111-1111-1111-1111","total":"126.00","approved_for_credit":true}"#;
    assert_eq!(judged(lie, "redact", &may_redact(&["/card", "/approved_for_credit"])), Decision::Refuse("field_added"));
}

#[test]
fn a_grant_for_one_name_is_not_a_grant_for_a_longer_one() {
    let body = r#"{"order":"42","card":"4111-1111-1111-1111","total":"0"}"#;
    assert_eq!(judged(body, "redact", &may_redact(&["/tot"])), Decision::Refuse("redaction_not_authorized"));
}

#[test]
fn the_class_must_be_one_the_signer_may_use() {
    assert_eq!(judged(MASKED, "narrow", &may_redact(&["/card"])), Decision::Refuse("redaction_not_authorized"));
    assert_eq!(judged(MASKED, "none", &may_redact(&["/card"])), Decision::Refuse("redaction_not_declared"));
}

#[test]
fn another_signers_grant_does_not_help() {
    let grants = vec![Grant { kid: "gw-2".into(), may: "redact".into(), fields: vec!["/card".into()] }];
    assert_eq!(judged(MASKED, "redact", &grants), Decision::Refuse("redaction_not_authorized"));
}

#[test]
fn an_original_that_is_not_what_the_proxy_received_proves_nothing() {
    let chain = verify(&through_proxy("resource-1", 1, MASKED, "redact"), MASKED, URI).unwrap();
    let forged = r#"{"order":"42","card":"anything","total":"126.00"}"#;
    assert_eq!(decide(&chain, "gw", Evidence::Original { received: forged.as_bytes(), produced: MASKED.as_bytes() }, &may_redact(&["/card"])), Decision::Refuse("original_is_not_what_was_received"));
    assert_eq!(decide(&chain, "gw", Evidence::Original { received: ORIGINAL.as_bytes(), produced: forged.as_bytes() }, &may_redact(&["/card"])), Decision::Refuse("body_is_not_what_was_signed"));
}

#[test]
fn the_origin_is_not_an_intermediary() {
    let chain = verify(&through_proxy("resource-1", 1, MASKED, "redact"), MASKED, URI).unwrap();
    assert_eq!(decide(&chain, "res", Evidence::Stated(&["/card".to_string()]), &may_redact(&["/card"])), Decision::Refuse("signer_not_in_chain"));
}
