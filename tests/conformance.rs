//! Runs the shared AAuth response-signing test cases (stafordtituss/amep, interop/aauth-response-signing) against this verifier and policy.
//! The cases are not part of this repository: AAUTH_FIXTURES names the folder that holds expected.json, keys.json and fixtures/. Without
//! it this test does nothing. Run it with `node conformance.mjs <folder>`.
use base64::{engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64URL}, Engine};
use response_signer::chain::{verify_chain_with, Chain, KnownKey, Request, Response};
use response_signer::fields::{param, parse_dictionary, Bare};
use response_signer::policy::{decide, Decision, Evidence, Grant};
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

fn headers_of(fixture: &Value) -> HashMap<String, String> {
    let mut out: HashMap<String, String> = HashMap::new();
    for pair in fixture["response"]["headers"].as_array().unwrap() {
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
    if let Some(label) = why.strip_suffix("'s signature does not match what it covers") {
        let inputs = parse_dictionary(&headers["signature-input"]).unwrap();
        let covered = inputs.iter().any(|m| m.items.iter().any(|i| i.value == Bare::Str("signature".into()) && param(&i.params, "key") == Some(&Bare::Str(label.into()))));
        return if covered { "upstream_signature_invalid".into() } else { "signature_invalid".into() };
    }
    why.to_string()
}

fn run(fixture: &Value, jwks: &Value) -> (Value, Option<Chain>) {
    let headers = headers_of(fixture);
    let body = B64.decode(text(&fixture["response"]["body_b64"])).unwrap();
    let request = Request { method: text(&fixture["request"]["method"]), authority: "", path: "", signature: None, target_uri: fixture["request"]["target_uri"].as_str() };
    let keys = |kid: &str| jwks["keys"].as_array().unwrap().iter().find(|k| k["kid"] == kid).map(|k| KnownKey {
        id: kid.to_string(),
        public: B64URL.decode(text(&k["x"])).unwrap().try_into().unwrap(),
        resource: k["roles"].as_array().is_some_and(|roles| roles.iter().any(|r| r == "resource")),
    });
    // The cases carry a fixed signing time, so their age is not what is being tested.
    match verify_chain_with(&Response { status: fixture["response"]["status"].as_u64().unwrap() as u16, headers: &headers, body: &body }, &request, &|_, _| None, &|_, _| None, &keys, i64::MAX - 120, None) {
        Ok(chain) => {
            let mut out = json!({ "verified": true, "chain": chain.hops.iter().rev().map(|h| h.label.clone()).collect::<Vec<_>>() });
            let mods: serde_json::Map<String, Value> = chain.hops.iter().filter_map(|h| h.mod_class.as_ref().map(|m| (h.label.clone(), Value::String(m.clone())))).collect();
            if !mods.is_empty() { out["mods"] = Value::Object(mods); }
            (out, Some(chain))
        }
        Err(why) => (json!({ "verified": false, "reason": code(&headers, &why) }), None),
    }
}

#[test]
fn the_shared_aauth_response_signing_cases() {
    let Ok(dir) = std::env::var("AAUTH_FIXTURES") else { println!("AAUTH_FIXTURES is not set: the shared cases were not run"); return };
    let dir = Path::new(&dir);
    let read = |path: &Path| -> Value { serde_json::from_slice(&fs::read(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))).unwrap() };
    let (expected, jwks) = (read(&dir.join("expected.json")), read(&dir.join("keys.json")));
    let mut results: Vec<(String, Option<String>)> = Vec::new();
    let mut report = |name: &str, got: &Value, want: &Value| {
        let ok = got == want;
        results.push((name.to_string(), (!ok).then(|| format!("expected {want}, got {got}"))));
        println!("{} {name:52} {got}{}", if ok { "ok  " } else { "FAIL" }, if ok { String::new() } else { format!("   expected {want}") });
    };
    for (name, want) in expected.as_object().unwrap() {
        let fixture = read(&dir.join("fixtures").join(format!("{name}.json")));
        let (found, chain) = run(&fixture, &jwks);
        if fixture.get("policy").is_none() { report(name, &found, want); continue; }
        report(&format!("{name} signature_chain"), &found, &want["signature_chain"]);
        let grants: Vec<Grant> = fixture["policy"]["authorizations"].as_array().unwrap().iter().map(|a| Grant {
            kid: text(&a["keyid"]).into(), may: text(&a["may"]).into(), fields: a["fields"].as_array().unwrap().iter().map(|f| text(f).to_string()).collect(),
        }).collect();
        let decision = match &chain {
            None => json!({ "decision": "refuse", "reason": "signature_chain_not_verified" }),
            Some(chain) => match decide(chain, text(&fixture["redaction"]["signer"]), Evidence::Stated(&[text(&fixture["redaction"]["field"]).to_string()]), &grants) {
                Decision::Permit => json!({ "decision": "permit" }),
                Decision::Refuse(reason) => json!({ "decision": "refuse", "reason": reason }),
            },
        };
        report(&format!("{name} policy"), &decision, &want["policy"]);
    }
    let (total, failed) = (results.len(), results.iter().filter(|(_, failure)| failure.is_some()).count());
    if let Ok(path) = std::env::var("AAUTH_JUNIT") { fs::write(&path, junit(&results)).unwrap_or_else(|e| panic!("{path}: {e}")); }
    println!("\n{} of {total} results as expected", total - failed);
    assert_eq!(failed, 0, "{failed} of {total} results differ from expected.json");
}
