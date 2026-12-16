//! The library's verifier, layer signer and policy check behind one JSON-in, JSON-out function, for the replay page. There is no
//! cryptography or verification logic here: every verdict comes from `response-signer`.
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64URL, Engine};
use response_signer::chain::{self, Chain, KnownKey, Request, Response};
use response_signer::{fields_profile, key_record, policy, sign};
use serde_json::{json, Value};
use std::collections::HashMap;

fn text<'a>(v: &'a Value, key: &str) -> &'a str { v[key].as_str().unwrap_or_default() }

fn headers_of(message: &Value) -> HashMap<String, String> {
    message["headers"].as_object().into_iter().flatten().filter_map(|(k, v)| Some((k.to_lowercase(), v.as_str()?.to_string()))).collect()
}

fn public_of(key: &Value) -> Option<[u8; 32]> { B64URL.decode(key["x"].as_str()?).ok()?.try_into().ok() }

fn request_of(v: &Value) -> Request<'_> {
    Request { method: text(v, "method"), authority: text(v, "authority"), path: text(v, "path"), signature: v["signature"].as_str(), target_uri: None, signed: None }
}

fn chain_json(chain: &Chain) -> Value {
    json!(chain.hops.iter().map(|h| json!({
        "label": h.label, "signer": h.signer_id, "kid": h.kid, "created": h.created, "origin": h.is_origin,
        "digest": h.digest, "received": h.received_digest, "mod": h.mod_class, "changed": h.changed,
    })).collect::<Vec<_>>())
}

fn verified(input: &Value, response: &Response, request: &Request) -> Result<Chain, String> {
    let keys = input["keys"].as_array().cloned().unwrap_or_default();
    let find = |id: &str, kid: &str| keys.iter().find(|k| k["id"] == id && k["kid"] == kid).and_then(public_of);
    chain::verify_chain(response, request, &find, &|_, _| None, input["now"].as_i64().unwrap_or(0), None)
}

fn handle(input: &Value) -> Value {
    let headers = headers_of(&input["response"]);
    let body = text(&input["response"], "body").as_bytes();
    let response = Response { status: input["response"]["status"].as_u64().unwrap_or(0) as u16, headers: &headers, body };
    let request = request_of(&input["request"]);
    let now = input["now"].as_i64().unwrap_or(0);
    match text(input, "op") {
        "verify" => match verified(input, &response, &request) {
            Ok(chain) => json!({ "ok": true, "outer": chain.outer, "hops": chain_json(&chain) }),
            Err(error) => json!({ "ok": false, "error": error }),
        },
        "verify_fields" => {
            let keys = input["keys"].as_array().cloned().unwrap_or_default();
            let find = |kid: &str| {
                let k = keys.iter().find(|k| k["kid"] == kid)?;
                Some(KnownKey { id: text(k, "id").to_string(), public: public_of(k)?, resource: k["resource"] == true })
            };
            match fields_profile::verify(&response, &request, &find, now, None) {
                Ok(found) => json!({ "ok": true, "outer": found.chain.outer, "hops": chain_json(&found.chain), "hidden": found.hidden }),
                Err(no) => json!({ "ok": false, "error": no.reason, "fields": no.fields }),
            }
        }
        "base" => match chain::signature_base(&response, &request, text(input, "label")) {
            Ok(base) => json!({ "ok": true, "base": base }),
            Err(error) => json!({ "ok": false, "error": error }),
        },
        // What an intermediary does: verify what arrived, then add its own signature over what it sends on.
        "forward" => {
            let chain = match verified(input, &response, &request) { Ok(c) => c, Err(error) => return json!({ "ok": false, "error": error }) };
            let get = |name: &str| headers.get(name).map(String::as_str).unwrap_or_default();
            let upstream = sign::Upstream {
                status: response.status, content_type: get("content-type"), content_digest: get("content-digest"),
                signature: get("signature"), signature_input: get("signature-input"), signature_key: get("signature-key"),
                received_digest: headers.get("aauth-received-digest").map(String::as_str), outer: &chain.outer,
            };
            let l = &input["layer"];
            let seed = match sign::hex32(text(l, "seed")) { Ok(s) => s, Err(error) => return json!({ "ok": false, "error": error }) };
            let layer = sign::Layer { label: text(l, "label"), signer_id: text(l, "id"), kid: text(l, "kid"), agent_token: None, seed, created: l["created"].as_u64().unwrap_or(0), mod_class: l["mod"].as_str() };
            let new_body = text(input, "body");
            match sign::sign_layer(&upstream, &layer, new_body.as_bytes()) {
                Ok(set) => {
                    let mut out = input["response"]["headers"].as_object().cloned().unwrap_or_default();
                    for (name, value) in set { out.insert(name, json!(value)); }
                    json!({ "ok": true, "response": { "status": response.status, "headers": out, "body": new_body } })
                }
                Err(error) => json!({ "ok": false, "error": error }),
            }
        }
        "assess" => {
            let chain = match verified(input, &response, &request) { Ok(c) => c, Err(error) => return json!({ "ok": false, "error": error }) };
            let grants = grants_of(input);
            let received = input["received"].as_str().map(str::as_bytes);
            answer(policy::assess(&chain, text(input, "label"), received, body, &[], &grants, true))
        }
        "assess_hidden" => {
            let keys = input["keys"].as_array().cloned().unwrap_or_default();
            let find = |kid: &str| {
                let k = keys.iter().find(|k| k["kid"] == kid)?;
                Some(KnownKey { id: text(k, "id").to_string(), public: public_of(k)?, resource: k["resource"] == true })
            };
            match fields_profile::verify(&response, &request, &find, now, None) {
                Ok(found) => answer(policy::assess_hidden(&found.chain, &found.hidden, &grants_of(input))),
                Err(no) => json!({ "ok": false, "error": no.reason }),
            }
        }
        "resolve_key" => match key_record::resolve(text(input, "kid"), &input["record"]) {
            Ok((key, source)) => json!({ "ok": true, "source": source.code(), "x": B64URL.encode(key.public) }),
            Err(error) => json!({ "ok": false, "error": error }),
        },
        other => json!({ "ok": false, "error": format!("unknown operation {other}") }),
    }
}

fn grants_of(input: &Value) -> Vec<policy::Grant> {
    input["grants"].as_array().into_iter().flatten().map(|g| policy::Grant {
        kid: text(g, "kid").to_string(), may: text(g, "may").to_string(),
        fields: g["fields"].as_array().into_iter().flatten().filter_map(|f| f.as_str().map(String::from)).collect(),
    }).collect()
}

fn answer(assessment: policy::Assessment) -> Value {
    match assessment {
        policy::Assessment::Permit { changed } => json!({ "ok": true, "decision": "permit", "changed": changed }),
        policy::Assessment::Refuse { reason, changed } => json!({ "ok": true, "decision": "refuse", "reason": reason, "changed": changed }),
        policy::Assessment::Indeterminate(reason) => json!({ "ok": true, "decision": "indeterminate", "reason": reason }),
    }
}

#[no_mangle]
pub extern "C" fn alloc(len: usize) -> *mut u8 {
    Box::into_raw(vec![0u8; len].into_boxed_slice()) as *mut u8
}

/// # Safety
/// `ptr` and `len` must be a buffer from `alloc` or from a previous `run`, not yet freed.
#[no_mangle]
pub unsafe extern "C" fn dealloc(ptr: *mut u8, len: usize) {
    drop(Box::from_raw(std::ptr::slice_from_raw_parts_mut(ptr, len)));
}

/// Takes UTF-8 JSON and returns UTF-8 JSON, as `(pointer << 32) | length`.
///
/// # Safety
/// `ptr` and `len` must be a buffer from `alloc` holding the input.
#[no_mangle]
pub unsafe extern "C" fn run(ptr: *const u8, len: usize) -> u64 {
    let input = serde_json::from_slice(std::slice::from_raw_parts(ptr, len)).unwrap_or(Value::Null);
    let out = handle(&input).to_string().into_bytes().into_boxed_slice();
    let out_len = out.len() as u64;
    ((Box::into_raw(out) as *mut u8 as u64) << 32) | out_len
}
