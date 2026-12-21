//! Request-signature binding, per-field digests and stored keys. The shared cases cover the main paths; these also cover what they don't,
//! in particular the ways each could be got around. All keys here are made up for the test.
use base64::{engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64URL}, Engine};
use ed25519_dalek::{Signer, SigningKey};
use response_signer::chain::{verify_chain_with, Chain, KnownKey, Request, Response, SignedRequest};
use response_signer::fields_profile::{self, Refused, Verified};
use response_signer::key_record::{resolve, thumbprint, Source};
use response_signer::policy::{assess, assess_hidden, assess_hidden_by, Assessment, Grant};
use response_signer::sign::content_digest;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::HashMap;

const URI: &str = "https://api.example/orders/42";
const BODY: &str = r#"{"order":"42","total":"126.00"}"#;

fn key(seed: u8) -> SigningKey { SigningKey::from_bytes(&[seed; 32]) }
fn known(kid: &str) -> Option<KnownKey> {
    let (seed, resource) = match kid { "res-key" => (1, true), "gw-key" => (2, false), "agent-key" => (3, false), _ => return None };
    Some(KnownKey { id: kid.into(), public: key(seed).verifying_key().to_bytes(), resource })
}
fn sign(seed: u8, base: &str) -> String { format!(":{}:", B64.encode(key(seed).sign(base.as_bytes()).to_bytes())) }

/// An agent's signature on `GET uri`: its signature-input and signature headers.
fn signed_get(uri: &str, created: i64) -> (String, String) {
    let params = format!(r#"("@method" "@target-uri");created={created};keyid="agent-key""#);
    let base = format!("\"@method\": GET\n\"@target-uri\": {uri}\n\"@signature-params\": {params}");
    (format!("req={params}"), format!("req={}", sign(3, &base)))
}

/// A resource's response bound to the request signature `request_signature`.
fn bound_response(request_signature: &str) -> HashMap<String, String> {
    let digest = content_digest(BODY.as_bytes());
    let params = r#"("@status" "content-type" "content-digest" "signature";req;key="req");created=10;keyid="res-key""#;
    let value = request_signature.strip_prefix("req=").unwrap();
    let base = format!("\"@status\": 200\n\"content-type\": application/json\n\"content-digest\": {digest}\n\"signature\";req;key=\"req\": {value}\n\"@signature-params\": {params}");
    HashMap::from([
        ("content-type".into(), "application/json".into()),
        ("content-digest".into(), digest),
        ("signature-input".into(), format!("res={params}")),
        ("signature".into(), format!("res={}", sign(1, &base))),
    ])
}

fn check(headers: &HashMap<String, String>, method: &str, uri: &str, request: &(String, String)) -> Result<Chain, String> {
    check_with_body(headers, method, uri, request, None, b"")
}

/// As `check`, for a request that arrived with `body` and the content-digest header `digest`.
fn check_with_body(headers: &HashMap<String, String>, method: &str, uri: &str, request: &(String, String), digest: Option<&str>, body: &[u8]) -> Result<Chain, String> {
    let request = Request { method, authority: "", path: "", signature: None, target_uri: Some(uri), signed: Some(SignedRequest { signature_input: &request.0, signature: &request.1, content_digest: digest, body, keys: &known }) };
    verify_chain_with(&Response { status: 200, headers, body: BODY.as_bytes() }, &request, &|_, _| None, &|_, _| None, &known, 100, None)
}

/// A POST of `body` to `uri`, signed by the agent over its method, URI and content-digest.
fn signed_post(uri: &str, body: &[u8]) -> (String, String) {
    let params = r#"("@method" "@target-uri" "content-digest");created=5;keyid="agent-key""#;
    let base = format!("\"@method\": POST\n\"@target-uri\": {uri}\n\"content-digest\": {}\n\"@signature-params\": {params}", content_digest(body));
    (format!("req={params}"), format!("req={}", sign(3, &base)))
}

#[test]
fn a_response_bound_to_the_request_verifies() {
    let request = signed_get(URI, 5);
    assert!(check(&bound_response(&request.1), "GET", URI, &request).is_ok());
}

#[test]
fn it_is_not_a_response_to_another_request_for_the_same_url() {
    let (first, second) = (signed_get(URI, 5), signed_get(URI, 6));
    assert_eq!(check(&bound_response(&first.1), "GET", URI, &second).unwrap_err(), "res's signature does not match what it covers");
}

#[test]
fn copying_the_request_signature_onto_another_url_is_caught() {
    let request = signed_get(URI, 5);
    assert_eq!(check(&bound_response(&request.1), "GET", "https://api.example/orders/43", &request).unwrap_err(), "the request's signature does not match this request");
}

#[test]
fn copying_the_request_signature_onto_another_method_is_caught() {
    let request = signed_get(URI, 5);
    assert_eq!(check(&bound_response(&request.1), "DELETE", URI, &request).unwrap_err(), "the request's signature does not match this request");
}

#[test]
fn a_request_signature_that_does_not_cover_the_url_is_not_enough() {
    let params = r#"("@method");created=5;keyid="agent-key""#;
    let request = (format!("req={params}"), format!("req={}", sign(3, &format!("\"@method\": GET\n\"@signature-params\": {params}"))));
    assert_eq!(check(&bound_response(&request.1), "GET", URI, &request).unwrap_err(), "the request's signature does not cover its method and target");
}

#[test]
fn a_request_with_a_body_verifies_when_its_signature_covers_the_body() {
    let body = br#"{"amount":"12.00"}"#;
    let request = signed_post(URI, body);
    assert!(check_with_body(&bound_response(&request.1), "POST", URI, &request, Some(&content_digest(body)), body).is_ok());
}

#[test]
fn copying_the_request_signature_onto_another_body_is_caught() {
    let (signed, other) = (br#"{"amount":"12.00"}"#, br#"{"amount":"126.00"}"#);
    let request = signed_post(URI, signed);
    assert_eq!(check_with_body(&bound_response(&request.1), "POST", URI, &request, Some(&content_digest(other)), other).unwrap_err(), "the request's signature does not match this request");
}

#[test]
fn a_request_body_that_does_not_match_its_content_digest_is_refused() {
    let (signed, other) = (br#"{"amount":"12.00"}"#, br#"{"amount":"126.00"}"#);
    let request = signed_post(URI, signed);
    assert_eq!(check_with_body(&bound_response(&request.1), "POST", URI, &request, Some(&content_digest(signed)), other).unwrap_err(), "the request's content-digest does not match its body");
}

#[test]
fn a_request_signature_that_does_not_cover_the_body_is_not_enough() {
    let body = br#"{"amount":"12.00"}"#;
    let request = signed_get(URI, 5);
    assert_eq!(check_with_body(&bound_response(&request.1), "GET", URI, &request, Some(&content_digest(body)), body).unwrap_err(), "the request's signature does not cover its content-digest");
}

#[test]
fn a_response_that_does_not_cover_the_request_signature_is_refused() {
    let request = signed_get(URI, 5);
    let mut headers = bound_response(&request.1);
    headers.insert("signature-input".into(), r#"res=("@status" "content-type" "content-digest" "@method";req "@target-uri";req);created=10;keyid="res-key""#.into());
    assert_eq!(check(&headers, "GET", URI, &request).unwrap_err(), "res does not cover the request's signature");
}

fn salt(pointer: &str) -> Vec<u8> { Sha256::digest(pointer.as_bytes())[..16].to_vec() }

/// Headers of a response with field digests for order (fixed), card and total (hideable), re-signed by a gateway that declares `hidden`.
fn hiding(hidden: &[&str]) -> HashMap<String, String> {
    let mut digests = serde_json::Map::new();
    let mut salts = serde_json::Map::new();
    for (pointer, value, hideable) in [("/order", "42", false), ("/card", "4111", true), ("/total", "126.00", true)] {
        let mut hash = Sha256::new();
        hash.update(salt(pointer));
        hash.update(pointer);
        hash.update(json!(value).to_string());
        digests.insert(pointer.into(), json!({ "digest": B64.encode(hash.finalize()), "hideable": hideable }));
        if !hidden.contains(&pointer) { salts.insert(pointer.into(), json!(B64.encode(salt(pointer)))); }
    }
    let encode = |v: serde_json::Value| B64.encode(v.to_string());
    let (digests, hidden) = (encode(digests.into()), encode(json!(hidden)));
    let res = r#"("@status" "content-type" "aauth-field-digests" "@method";req "@target-uri";req);created=10;keyid="res-key""#;
    let res_sig = sign(1, &format!("\"@status\": 200\n\"content-type\": application/json\n\"aauth-field-digests\": {digests}\n\"@method\";req: GET\n\"@target-uri\";req: {URI}\n\"@signature-params\": {res}"));
    let gw = r#"("signature";key="res" "aauth-hidden" "content-type" "@status");created=20;keyid="gw-key""#;
    let gw_sig = sign(2, &format!("\"signature\";key=\"res\": {res_sig}\n\"aauth-hidden\": {hidden}\n\"content-type\": application/json\n\"@status\": 200\n\"@signature-params\": {gw}"));
    HashMap::from([
        ("content-type".into(), "application/json".into()),
        ("aauth-field-digests".into(), digests),
        ("aauth-field-salts".into(), encode(salts.into())),
        ("aauth-hidden".into(), hidden),
        ("signature-input".into(), format!("res={res}, gw={gw}")),
        ("signature".into(), format!("res={res_sig}, gw={gw_sig}")),
    ])
}

fn fields(hidden: &[&str], body: &str) -> Result<Verified, Refused> {
    let headers = hiding(hidden);
    let request = Request { method: "GET", authority: "", path: "", signature: None, target_uri: Some(URI), signed: None };
    fields_profile::verify(&Response { status: 200, headers: &headers, body: body.as_bytes() }, &request, &known, 100, None)
}
fn refused(hidden: &[&str], body: &str) -> (String, Vec<String>) { let no = fields(hidden, body).unwrap_err(); (no.reason, no.fields) }
fn because(reason: &str, fields: &[&str]) -> (String, Vec<String>) { (reason.into(), fields.iter().map(|f| f.to_string()).collect()) }

#[test]
fn a_declared_hide_verifies() {
    assert_eq!(fields(&["/card"], r#"{"order":"42","total":"126.00"}"#).unwrap().hidden, ["/card"]);
}

#[test]
fn an_undeclared_hide_is_refused() {
    assert_eq!(refused(&["/card"], r#"{"order":"42"}"#), because("hidden_field_not_declared", &["/total"]));
}

#[test]
fn a_changed_value_is_refused() {
    assert_eq!(refused(&["/card"], r#"{"order":"42","total":"0.00"}"#), because("field_value_mismatch", &["/total"]));
}

#[test]
fn hiding_a_fixed_field_is_refused_even_when_declared() {
    assert_eq!(refused(&["/card", "/order"], r#"{"total":"126.00"}"#), because("field_not_hideable", &["/order"]));
}

#[test]
fn an_added_field_is_refused() {
    assert_eq!(refused(&["/card"], r#"{"order":"42","total":"126.00","refund_to":"me"}"#), because("field_not_signed", &["/refund_to"]));
}

#[test]
fn a_field_named_twice_is_refused() {
    assert_eq!(refused(&["/card"], r#"{"order":"42","total":"0.00","total":"126.00"}"#), because("duplicate_member_name", &["/total"]));
}

#[test]
fn a_name_repeated_below_the_top_level_is_found_by_its_pointer() {
    assert_eq!(fields_profile::duplicate_members(br#"{"a":{"b":1,"b":2},"c":[{"d":1},{"x/y":1,"x/y":2}],"e":{"f":1}}"#).unwrap(), vec!["/a/b", "/c/1/x~1y"]);
    assert_eq!(fields_profile::duplicate_members(br#"{"a":1,"a":{"b":1,"b":2},"a":3}"#).unwrap(), vec!["/a", "/a/b"]);
    assert!(fields_profile::duplicate_members(br#"{"total":126.00,"items":[1,2]}"#).unwrap().is_empty());
}

#[test]
fn a_hide_is_still_subject_to_policy() {
    let found = fields(&["/card"], r#"{"order":"42","total":"126.00"}"#).unwrap();
    let grant = |field: &str| [Grant { kid: "gw-key".into(), may: "redact".into(), fields: vec![field.into()] }];
    assert_eq!(assess_hidden(&found.chain, &found.hidden, &grant("/card")), Assessment::Permit { changed: None });
    assert_eq!(assess_hidden(&found.chain, &found.hidden, &grant("/total")), Assessment::Refuse { reason: "redaction_not_authorized", changed: None });
}

// ---- AAuth-Hidden keyed by signer label: two intermediaries, each hiding one field -----------------------------------------------------

/// The resource's response (order fixed; card and total hideable) re-signed by `gw1` and then `gw2`. `first` and `second` are the pointers
/// each declares; `forwarded_first` is what `gw2` puts in `gw1`'s member on the way on; `gone` are the fields whose salt is left out.
fn two_hiders(first: &[&str], second: &[&str], forwarded_first: &[&str], gone: &[&str]) -> HashMap<String, String> {
    let mut headers = hiding(gone);
    let list = |pointers: &[&str]| format!("({})", pointers.iter().map(|p| format!("\"{p}\"")).collect::<Vec<_>>().join(" "));
    let (digests, res, res_sig) = {
        let res = headers["signature-input"].split(", gw=").next().unwrap().strip_prefix("res=").unwrap().to_string();
        let res_sig = headers["signature"].split(", gw=").next().unwrap().strip_prefix("res=").unwrap().to_string();
        (headers["aauth-field-digests"].clone(), res, res_sig)
    };
    assert!(!digests.is_empty());
    let one = r#"("signature";key="res" "aauth-hidden";key="gw1" "content-type" "@status");created=20;keyid="gw-key""#;
    let one_sig = sign(2, &format!("\"signature\";key=\"res\": {res_sig}\n\"aauth-hidden\";key=\"gw1\": {}\n\"content-type\": application/json\n\"@status\": 200\n\"@signature-params\": {one}", list(first)));
    let two = r#"("signature";key="gw1" "aauth-hidden";key="gw2" "content-type" "@status");created=30;keyid="agent-key""#;
    let two_sig = sign(3, &format!("\"signature\";key=\"gw1\": {one_sig}\n\"aauth-hidden\";key=\"gw2\": {}\n\"content-type\": application/json\n\"@status\": 200\n\"@signature-params\": {two}", list(second)));
    headers.insert("aauth-hidden".into(), format!("gw1={}, gw2={}", list(forwarded_first), list(second)));
    headers.insert("signature-input".into(), format!("res={res}, gw1={one}, gw2={two}"));
    headers.insert("signature".into(), format!("res={res_sig}, gw1={one_sig}, gw2={two_sig}"));
    headers
}

fn verify_fields(headers: &HashMap<String, String>, body: &str) -> Result<Verified, Refused> {
    let request = Request { method: "GET", authority: "", path: "", signature: None, target_uri: Some(URI), signed: None };
    fields_profile::verify(&Response { status: 200, headers, body: body.as_bytes() }, &request, &known, 100, None)
}

const BOTH_GONE: &str = r#"{"order":"42"}"#;

#[test]
fn two_intermediaries_each_hiding_one_field_verifies() {
    let headers = two_hiders(&["/card"], &["/total"], &["/card"], &["/card", "/total"]);
    let found = verify_fields(&headers, BOTH_GONE).unwrap();
    assert_eq!(found.hidden, ["/card", "/total"]);
    assert_eq!(found.hidden_by, [("gw1".to_string(), vec!["/card".to_string()]), ("gw2".to_string(), vec!["/total".to_string()])]);
    let grants = |second: &str| [Grant { kid: "gw-key".into(), may: "redact".into(), fields: vec!["/card".into()] }, Grant { kid: "agent-key".into(), may: "redact".into(), fields: vec![second.into()] }];
    assert_eq!(assess_hidden_by(&found.chain, &found.hidden, &found.hidden_by, &grants("/total")), Assessment::Permit { changed: None });
    assert_eq!(assess_hidden_by(&found.chain, &found.hidden, &found.hidden_by, &grants("/card")), Assessment::Refuse { reason: "redaction_not_authorized", changed: None });
    // The list alone does not say who hid what.
    assert_eq!(assess_hidden(&found.chain, &found.hidden, &grants("/total")), Assessment::Refuse { reason: "hider_not_identified", changed: None });
}

#[test]
fn a_second_intermediary_that_removes_a_field_without_declaring_it_is_refused() {
    let headers = two_hiders(&["/card"], &[], &["/card"], &["/card", "/total"]);
    let no = verify_fields(&headers, BOTH_GONE).unwrap_err();
    assert_eq!((no.reason, no.fields), because("hidden_field_not_declared", &["/total"]));
}

#[test]
fn a_second_intermediary_that_changes_the_first_ones_member_is_refused() {
    // gw2 adds /total to gw1's entry, to put its own removal in gw1's name.
    let headers = two_hiders(&["/card"], &[], &["/card", "/total"], &["/card", "/total"]);
    let no = verify_fields(&headers, BOTH_GONE).unwrap_err();
    assert_eq!(no.reason, "gw1's signature does not match what it covers");
}

#[test]
fn a_member_its_signer_did_not_sign_is_refused() {
    let mut headers = two_hiders(&["/card"], &["/total"], &["/card"], &["/card", "/total"]);
    *headers.get_mut("aauth-hidden").unwrap() += r#", res=("/order")"#;
    let no = verify_fields(&headers, BOTH_GONE).unwrap_err();
    assert_eq!(no.reason, "aauth-hidden has an entry for res that res did not sign");
}

#[test]
fn without_the_received_body_a_strict_policy_does_not_decide() {
    let chain = Chain { outer: "gw".into(), hops: vec![] };
    assert_eq!(assess(&chain, "gw", None, b"{}", &[], &[], true), Assessment::Indeterminate("received_body_unavailable"));
}

fn jwk(seed: u8) -> serde_json::Value { json!({ "kty": "OKP", "crv": "Ed25519", "kid": "old", "x": B64URL.encode(key(seed).verifying_key().to_bytes()), "roles": ["resource"] }) }
fn print(seed: u8) -> String { thumbprint(&key(seed).verifying_key().to_bytes()) }
fn from(record: serde_json::Value) -> Result<Source, &'static str> { resolve("old", &record).map(|(_, source)| source) }

#[test]
fn a_stored_jwk_is_used() { assert_eq!(from(json!({ "kid": "old", "jwk": jwk(7) })), Ok(Source::StoredJwk)); }

#[test]
fn a_past_key_matching_the_stored_thumbprint_is_used_wherever_it_is_in_the_list() {
    assert_eq!(from(json!({ "kid": "old", "jkt": print(7), "past_keys": [jwk(8), jwk(7)] })), Ok(Source::PastKeys));
}

#[test]
fn a_past_key_that_does_not_match_the_thumbprint_is_refused() {
    assert_eq!(from(json!({ "kid": "old", "jkt": print(7), "past_keys": [jwk(8)] })), Err("stored_thumbprint_mismatch"));
}

#[test]
fn past_keys_without_a_stored_thumbprint_are_not_believed() {
    assert_eq!(from(json!({ "kid": "old", "past_keys": [jwk(7)] })), Err("unknown_key"));
}

#[test]
fn a_record_for_another_key_id_is_not_used() {
    assert_eq!(from(json!({ "kid": "other", "jwk": jwk(7) })), Err("unknown_key"));
}
