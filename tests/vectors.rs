//! The reference implementation's vectors (JavaScript, not published here), held byte for byte. Ed25519 is deterministic, so
//! the same seed, time and base must give the same signature.
use response_signer::sign::{hex32, labels, sign_layer, Layer, Upstream};
use serde_json::Value;
use std::collections::BTreeMap;

fn text(v: &Value) -> &str { v.as_str().expect("a string") }
fn headers(v: &Value) -> BTreeMap<String, String> { v.as_object().unwrap().iter().map(|(k, v)| (k.clone(), text(v).to_string())).collect() }

#[test]
fn every_vector_matches_the_reference_byte_for_byte() {
    let doc: Value = serde_json::from_str(include_str!("../vectors/cases.json")).unwrap();
    let up = &doc["upstream"];
    let up_headers = headers(&up["headers"]);
    let outer = labels(&up_headers["signature-input"]).pop().expect("an upstream signature");
    assert_eq!(outer, "origin");
    let cases = doc["cases"].as_array().unwrap();
    assert!(cases.len() >= 4, "the vectors were not generated");
    for case in cases {
        let input = &case["input"];
        let name = text(&case["name"]);
        let upstream = Upstream {
            status: up["status"].as_u64().unwrap() as u16,
            content_type: &up_headers["content-type"],
            content_digest: &up_headers["content-digest"],
            signature: &up_headers["signature"],
            signature_input: &up_headers["signature-input"],
            signature_key: &up_headers["signature-key"],
            received_digest: up_headers.get("aauth-received-digest").map(String::as_str),
            outer: &outer,
        };
        let layer = Layer {
            label: text(&input["label"]),
            signer_id: text(&input["signerId"]),
            kid: text(&input["kid"]),
            agent_token: input["agentToken"].as_str(),
            seed: hex32(text(&input["seedHex"])).unwrap(),
            created: input["created"].as_u64().unwrap(),
            mod_class: input["mod"].as_str(),
        };
        let mut got = up_headers.clone();
        for (k, v) in sign_layer(&upstream, &layer, text(&input["newBody"]).as_bytes()).unwrap() { got.insert(k, v); }
        assert_eq!(got, headers(&case["expected"]["headers"]), "headers differ in the case: {name}");
    }
}

// ── Step 2: verification and redaction ─────────────────────────────────────────────────────────────────────────────────────────
use response_signer::chain::{verify_chain, Request, Response};
use response_signer::redact::remove_paths;
use std::collections::HashMap;

fn key32(hex: &str) -> [u8; 32] { hex32(hex).expect("a 32 byte key") }

#[test]
fn verification_agrees_with_the_reference_on_every_case() {
    let doc: Value = serde_json::from_str(include_str!("../vectors/cases.json")).unwrap();
    let all: Vec<(String, String, [u8; 32])> = doc["keys"].as_array().unwrap().iter().map(|k| (text(&k["id"]).to_string(), text(&k["kid"]).to_string(), key32(text(&k["publicKeyHex"])))).collect();
    let issuers: Vec<(String, [u8; 32])> = doc["issuers"].as_array().unwrap().iter().map(|k| (text(&k["iss"]).to_string(), key32(text(&k["publicKeyHex"])))).collect();
    let cases = doc["verify"].as_array().unwrap();
    assert!(cases.len() >= 30, "the verify vectors were not generated");
    for case in cases {
        let name = text(&case["name"]);
        let known: Vec<&str> = case["known"].as_array().unwrap().iter().map(text).collect();
        let keys = |id: &str, kid: &str| all.iter().find(|(i, k, _)| i == id && k == kid && known.contains(&id)).map(|(_, _, key)| *key);
        let trusted: Vec<&str> = case["knownIssuers"].as_array().unwrap().iter().map(text).collect();
        let token_keys = |iss: &str, _kid: Option<&str>| issuers.iter().find(|(i, _)| i == iss && trusted.contains(&iss)).map(|(_, key)| *key);
        let headers: HashMap<String, String> = headers(&case["response"]["headers"]).into_iter().collect();
        let body = text(&case["response"]["body"]).as_bytes();
        let response = Response { status: case["response"]["status"].as_u64().unwrap() as u16, headers: &headers, body };
        let req = &case["request"];
        let request = Request { method: text(&req["method"]), authority: text(&req["authority"]), path: text(&req["path"]), signature: req["signature"].as_str(), target_uri: None, signed: None };
        let got = verify_chain(&response, &request, &keys, &token_keys, case["now"].as_i64().unwrap(), case["maxAge"].as_i64());
        let expect = &case["expect"];
        if expect["ok"].as_bool().unwrap() {
            let chain = got.unwrap_or_else(|e| panic!("{name}: refused: {e}"));
            let want: Vec<(String, String, Option<String>, bool, Option<String>)> = expect["hops"].as_array().unwrap().iter().map(|h| (text(&h["label"]).into(), text(&h["signerId"]).into(), h["issuer"].as_str().map(String::from), h["changed"].as_bool().unwrap(), h["mod"].as_str().map(String::from))).collect();
            let have: Vec<_> = chain.hops.iter().map(|h| (h.label.clone(), h.signer_id.clone(), h.issuer.clone(), h.changed, h.mod_class.clone())).collect();
            assert_eq!(have, want, "{name}: hops differ");
        } else {
            assert_eq!(got.err().unwrap_or_else(|| panic!("{name}: accepted what the reference refuses")), text(&expect["reason"]), "{name}: reason differs");
        }
    }
}

#[test]
fn redaction_keeps_what_it_does_not_touch_and_agrees_with_the_shared_cases() {
    let doc: Value = serde_json::from_str(include_str!("../vectors/body-cases.json")).unwrap();
    for case in doc["cases"].as_array().unwrap() {
        let paths: Vec<String> = case["paths"].as_array().unwrap().iter().map(|p| text(p).to_string()).collect();
        let out = remove_paths(text(&case["input"]).as_bytes(), &paths).unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), text(&case["expected"]), "{}", text(&case["name"]));
    }
    // Number text and key order survive, which a re-serialising JSON library would not promise.
    let out = remove_paths(br#"{"z":1.0,"drop":1,"a":12345678901234567890,"list":[{"k":1,"x":2},{"k":3,"x":4}]}"#, &["drop".into(), "list.*.x".into()]).unwrap();
    assert_eq!(String::from_utf8(out).unwrap(), r#"{"z":1.0,"a":12345678901234567890,"list":[{"k":1},{"k":3}]}"#);
    assert!(remove_paths(b"not json", &["a".into()]).is_err());
    assert!(remove_paths(b"{}", &["".into()]).is_err());
}

#[test]
fn a_signer_its_issuer_vouches_for_must_also_be_named() {
    use response_signer::chain::{unlisted_signer, Chain, Hop};
    let hop = |signer_id: &str, issuer: Option<&str>| Hop { label: "l".into(), signer_id: signer_id.into(), issuer: issuer.map(String::from), kid: "k".into(), created: 0, is_origin: false, digest: String::new(), received_digest: None, mod_class: None, changed: false };
    let chain = Chain { outer: "l".into(), hops: vec![hop("https://origin.example", None), hop("aauth:other@agents.example", Some("https://agents.example"))] };
    let named = |who: &str| { let who = who.to_string(); move |iss: &str, sub: &str| iss == "https://agents.example" && sub == who };
    assert_eq!(unlisted_signer(&chain, &named("aauth:gw@agents.example")).map(|h| h.signer_id.as_str()), Some("aauth:other@agents.example"));
    assert!(unlisted_signer(&chain, &named("aauth:other@agents.example")).is_none());
}
