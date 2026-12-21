//! Verifying a signed response through intermediaries, as sections 6.3 and 6.4 of the response-signing draft describe. Mirrors
//! `verifyChain` in the reference implementation (a JavaScript implementation of the same draft): the same checks in the same order, with the
//! same reasons, so a vector's failure and this module's failure agree.
//!
//! This answers who produced each version of the response. It does not say a change was permitted (section 7); that is the caller's policy.
use crate::fields::{param, parse_dictionary, Bare, Member};
use crate::sign::{content_digest, member};
use base64::{engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64URL}, Engine};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use std::collections::HashMap;

/// The request the origin answered, as the origin saw it.
pub struct Request<'a> {
    pub method: &'a str,
    pub authority: &'a str,
    pub path: &'a str,
    /// The request's own `signature` header, when the origin covers it.
    pub signature: Option<&'a str>,
    /// The request's full target URI, for an origin that binds `@target-uri` instead of the authority and the path.
    pub target_uri: Option<&'a str>,
    /// The request as its sender signed it. With this, the origin must bind its response to that signature.
    pub signed: Option<SignedRequest<'a>>,
}

/// A signed request: its `signature-input` and `signature` headers, its `content-digest` header and body, and the keys its signature may
/// be checked with.
pub struct SignedRequest<'a> {
    pub signature_input: &'a str,
    pub signature: &'a str,
    /// The request's `content-digest` header, if it has one.
    pub content_digest: Option<&'a str>,
    /// The request's body; empty when it has none.
    pub body: &'a [u8],
    pub keys: KeyidKeys<'a>,
}

/// What ties the body to the resource's signature: a digest of the whole body, or signed digests of its fields (see `fields_profile`).
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Profile {
    Body,
    Fields,
}

/// A key found by a signature's `keyid`, for responses that carry no Signature-Key header at all.
pub struct KnownKey {
    pub id: String,
    pub public: [u8; 32],
    /// Whether this key is the resource's own. A chain may only end at one that is: an intermediary's key cannot stand for the origin.
    pub resource: bool,
}

pub type KeyidKeys<'a> = &'a dyn Fn(&str) -> Option<KnownKey>;

pub struct Response<'a> {
    pub status: u16,
    /// Lower-case names.
    pub headers: &'a HashMap<String, String>,
    pub body: &'a [u8],
}

#[derive(Debug, Clone, PartialEq)]
pub struct Hop {
    pub label: String,
    pub signer_id: String,
    /// For a signer that presented an agent token: who issued it.
    pub issuer: Option<String>,
    pub kid: String,
    pub created: i64,
    pub is_origin: bool,
    /// The content-digest this signature covers.
    pub digest: String,
    pub received_digest: Option<String>,
    pub mod_class: Option<String>,
    pub changed: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Chain {
    /// The outermost signature: the one a further layer covers.
    pub outer: String,
    /// The origin first.
    pub hops: Vec<Hop>,
}

#[derive(Clone)]
struct Cid {
    name: String,
    req: bool,
    key: Option<String>,
}

impl Cid {
    fn new(name: &str, req: bool, key: Option<&str>) -> Cid { Cid { name: name.into(), req, key: key.map(String::from) } }
    fn text(&self) -> String { format!("\"{}\"{}{}", self.name, if self.req { ";req" } else { "" }, self.key.as_ref().map(|k| format!(";key=\"{k}\"")).unwrap_or_default()) }
}

const ORIGIN_COMPONENTS: [&str; 3] = ["@status", "content-type", "content-digest"];
const FIELD_ORIGIN_COMPONENTS: [&str; 3] = ["@status", "content-type", "aauth-field-digests"];

/// Checks that the request's signature `label` is a valid signature of this request. A response that covers only the signature's value
/// says nothing about the method, the URI or the body, so without this the signature could be copied onto any other request. A request
/// with a body must carry a content-digest of that body, and its signature must cover it.
fn check_request_signature(label: &str, request: &Request, signed: &SignedRequest) -> Result<(), String> {
    let has_body = !signed.body.is_empty();
    if has_body && signed.content_digest.map(str::trim) != Some(content_digest(signed.body).as_str()) { return Err("the request's content-digest does not match its body".into()); }
    let inputs = parse_dictionary(signed.signature_input).map_err(|e| format!("the request's signature-input cannot be read ({e})"))?;
    let signatures = parse_dictionary(signed.signature).map_err(|e| format!("the request's signature cannot be read ({e})"))?;
    let (Some(input), Some(signature)) = (inputs.iter().find(|m| m.label == label), signatures.iter().find(|m| m.label == label)) else { return Err(format!("the request has no signature called {label}")) };
    let mut lines = Vec::new();
    let mut names = Vec::new();
    for item in &input.items {
        let id = component(item)?;
        let value = match (id.name.as_str(), item.params.is_empty()) {
            ("@method", true) => request.method.to_uppercase(),
            ("@authority", true) => request.authority.to_lowercase(),
            ("@path", true) => request.path.to_string(),
            ("@target-uri", true) => request.target_uri.ok_or("the request's target URI is not known")?.to_string(),
            ("content-digest", true) => signed.content_digest.ok_or("the request's signature covers content-digest, and the request has none")?.trim().to_string(),
            _ => return Err(format!("the request's signature covers {}, which cannot be checked here", id.name)),
        };
        lines.push(format!("{}: {value}", id.text()));
        names.push(id.name);
    }
    let has = |name: &str| names.iter().any(|n| n == name);
    if !(has("@method") && (has("@target-uri") || (has("@authority") && has("@path")))) { return Err("the request's signature does not cover its method and target".into()); }
    if has_body && !has("content-digest") { return Err("the request's signature does not cover its content-digest".into()); }
    lines.push(format!("\"@signature-params\": {}", input.raw));
    let Some(Bare::Str(kid)) = param(&input.params, "keyid") else { return Err("the request's signature names no key".into()) };
    let Some(found) = (signed.keys)(kid) else { return Err(format!("the request is signed by {kid}, whose key is not known")) };
    let Some(Bare::Bytes(encoded)) = signature.items.first().map(|i| &i.value) else { return Err("the request's signature is not a byte sequence".into()) };
    let bytes = B64.decode(encoded).map_err(|_| "the request's signature is not base64".to_string())?;
    let verified = VerifyingKey::from_bytes(&found.public).ok().zip(Signature::from_slice(&bytes).ok()).map(|(key, sig)| key.verify(lines.join("\n").as_bytes(), &sig).is_ok()).unwrap_or(false);
    if !verified { return Err("the request's signature does not match this request".into()); }
    Ok(())
}

fn component(item: &crate::fields::Item) -> Result<Cid, String> {
    let Bare::Str(name) = &item.value else { return Err("a covered component is not a string".into()) };
    let req = matches!(param(&item.params, "req"), Some(Bare::Bool(true)));
    let key = match param(&item.params, "key") { Some(Bare::Str(k)) => Some(k.clone()), _ => None };
    Ok(Cid { name: name.clone(), req, key })
}

fn value_of(cid: &Cid, response: &Response, request: &Request, digest: &str) -> Result<String, String> {
    let header = |name: &str| response.headers.get(name).cloned();
    let upstream = |field: &str, label: &str| -> Result<String, String> {
        let value = header(field).ok_or_else(|| format!("{field} is missing"))?;
        parse_dictionary(&value)?.into_iter().find(|m| m.label == label).map(|m| m.raw).ok_or_else(|| format!("{field} has no entry for {label}"))
    };
    if cid.req {
        return match (cid.name.as_str(), &cid.key) {
            ("@method", None) => Ok(request.method.to_uppercase()),
            ("@authority", None) => Ok(request.authority.to_lowercase()),
            ("@path", None) => Ok(request.path.to_string()),
            ("@target-uri", None) => request.target_uri.map(String::from).ok_or_else(|| "the request's target URI is not known".to_string()),
            ("signature", Some(label)) => {
                let header = request.signed.as_ref().map(|s| s.signature).or(request.signature).ok_or("the request's signature is missing")?;
                member(header, label).map(String::from).ok_or_else(|| format!("signature has no entry for {label}"))
            }
            _ => Err(format!("cannot cover {} from the request", cid.name)),
        };
    }
    match (cid.name.as_str(), &cid.key) {
        ("@status", None) => Ok(response.status.to_string()),
        ("content-digest", None) => Ok(digest.to_string()),
        ("content-type", None) => header("content-type").map(|v| v.trim().to_string()).ok_or_else(|| "there is no content-type".to_string()),
        ("signature", Some(label)) => upstream("signature", label),
        ("aauth-received-digest", Some(label)) => upstream("aauth-received-digest", label),
        ("aauth-hidden", Some(label)) => upstream("aauth-hidden", label),
        (name @ ("aauth-field-digests" | "aauth-hidden"), None) => header(name).map(|v| v.trim().to_string()).ok_or_else(|| format!("there is no {name}")),
        _ => Err(format!("cannot cover {}", cid.name)),
    }
}

fn base_of(ids: &[Cid], params: &str, response: &Response, request: &Request, digest: &str) -> Result<String, String> {
    let mut lines = Vec::new();
    for id in ids { lines.push(format!("{}: {}", id.text(), value_of(id, response, request, digest)?)); }
    lines.push(format!("\"@signature-params\": {params}"));
    Ok(lines.join("\n"))
}

/// The signature base of one signature on a response: the exact text that signature was made over. For showing to a person; it verifies
/// nothing. A signature that another one covers was made over the digest that signer recorded as received, so that digest is used.
pub fn signature_base(response: &Response, request: &Request, label: &str) -> Result<String, String> {
    let h = response.headers;
    let inputs = parse_dictionary(h.get("signature-input").ok_or("the response is not signed")?)?;
    let input = inputs.iter().find(|m| m.label == label).ok_or_else(|| format!("there is no signature called {label}"))?;
    let ids = input.items.iter().map(component).collect::<Result<Vec<_>, _>>()?;
    let mut digest = h.get("content-digest").cloned().unwrap_or_default();
    let covering = inputs.iter().find(|m| m.items.iter().any(|i| component(i).is_ok_and(|c| c.name == "signature" && !c.req && c.key.as_deref() == Some(label))));
    if let (Some(by), Some(text)) = (covering, h.get("aauth-received-digest")) {
        if let Some(recorded) = parse_dictionary(text)?.iter().find(|m| m.label == by.label).and_then(text_of) { digest = recorded.to_string(); }
    }
    base_of(&ids, &input.raw, response, request, &digest)
}

/// The first hop vouched for by an issuer that is not among the signers accepted from it.
pub fn unlisted_signer<'a>(chain: &'a Chain, listed: &dyn Fn(&str, &str) -> bool) -> Option<&'a Hop> {
    chain.hops.iter().find(|hop| hop.issuer.as_deref().is_some_and(|iss| !listed(iss, &hop.signer_id)))
}

/// The issuer's public key for an agent token a signer presents, by the token's `iss` and `kid`; nothing for an issuer it does not trust.
pub type TokenKeys<'a> = &'a dyn Fn(&str, Option<&str>) -> Option<[u8; 32]>;

/// A signer that presented an agent token: who it is (the token's `sub`), who vouches for it, and the key it signs with. Mirrors
/// `agentTokenSigner` in the reference. Only Ed25519 tokens are accepted here, named `EdDSA` or `Ed25519` (RFC 9864), which our issuer writes (the reference also takes ES256 and RS256); the token must have
/// been valid when the response was signed (`created`), so a token that has since expired still vouches for what it signed while good.
fn agent_token_signer(jwt: &str, created: i64, token_keys: TokenKeys, label: &str) -> Result<(String, String, [u8; 32]), String> {
    let parts: Vec<&str> = jwt.split('.').collect();
    if parts.len() != 3 { return Err(format!("{label}'s agent token is not a JWT")); }
    let decode = |part: &str| -> Option<serde_json::Value> { B64URL.decode(part).ok().and_then(|bytes| serde_json::from_slice(&bytes).ok()) };
    let (Some(header), Some(claims)) = (decode(parts[0]), decode(parts[1])) else { return Err(format!("{label}'s agent token cannot be read")) };
    let typ = header["typ"].as_str();
    if typ != Some("aa-agent+jwt") { return Err(format!("{label}'s token is not an agent token (typ {})", typ.unwrap_or("missing"))); }
    let alg = header["alg"].as_str();
    if !matches!(alg, Some("EdDSA") | Some("Ed25519")) {
        return Err(format!("{label}'s agent token uses {}, which is not accepted", alg.unwrap_or("no algorithm")));
    }
    let (Some(iss), Some(sub)) = (claims["iss"].as_str(), claims["sub"].as_str()) else { return Err(format!("{label}'s agent token has no iss or sub")) };
    let Some(issuer_key) = token_keys(iss, header["kid"].as_str()) else { return Err(format!("{label}'s agent token is issued by {iss}, whose key is not known")) };
    let signature = B64URL.decode(parts[2]).ok().and_then(|bytes| Signature::from_slice(&bytes).ok());
    let signed = VerifyingKey::from_bytes(&issuer_key).ok().zip(signature).map(|(key, sig)| key.verify(format!("{}.{}", parts[0], parts[1]).as_bytes(), &sig).is_ok()).unwrap_or(false);
    if !signed { return Err(format!("{label}'s agent token is not signed by {iss}")); }
    let Some(exp) = claims["exp"].as_i64() else { return Err(format!("{label}'s agent token has no expiry")) };
    if created >= exp { return Err(format!("{label} signed after its agent token expired")); }
    if let Some(nbf) = claims["nbf"].as_i64() { if created < nbf { return Err(format!("{label} signed before its agent token was valid")); } }
    if let Some(iat) = claims["iat"].as_i64() { if created < iat - 60 { return Err(format!("{label} signed before its agent token was issued")); } }
    let jwk = &claims["cnf"]["jwk"];
    let x = (jwk["kty"] == "OKP" && jwk["crv"] == "Ed25519").then(|| jwk["x"].as_str()).flatten().and_then(|x| B64URL.decode(x).ok()).and_then(|bytes| <[u8; 32]>::try_from(bytes).ok());
    let Some(public) = x else { return Err(format!("{label}'s agent token binds no Ed25519 key")) };
    Ok((sub.to_string(), iss.to_string(), public))
}

fn text_of(member: &Member) -> Option<&str> { match &member.items.first()?.value { Bare::Str(s) | Bare::Token(s) | Bare::Bytes(s) => Some(s), _ => None } }

/// The fields each signer declared hidden, when AAuth-Hidden is a Dictionary keyed by signer label: nothing when it is the single header, or
/// absent. Says nothing about whether the signatures verify, so call it only on a response whose chain has.
pub(crate) fn hidden_by_signer(response: &Response) -> Result<Option<Vec<(String, Vec<String>)>>, String> {
    let h = response.headers;
    let inputs = parse_dictionary(h.get("signature-input").ok_or("the response is not signed")?)?;
    let keyed = inputs.iter().any(|m| m.items.iter().any(|i| component(i).is_ok_and(|c| c.name == "aauth-hidden" && c.key.is_some())));
    if !keyed { return Ok(None); }
    let mut all = Vec::new();
    for member in parse_dictionary(h.get("aauth-hidden").ok_or("there is no aauth-hidden")?)? {
        let mut pointers = Vec::new();
        for item in &member.items {
            let Bare::Str(pointer) = &item.value else { return Err(format!("{}'s aauth-hidden entry is not a list of strings", member.label)) };
            pointers.push(pointer.clone());
        }
        all.push((member.label, pointers));
    }
    Ok(Some(all))
}

/// Verifies the chain. `keys(id, kid)` returns the signer's public key, or nothing for a signer it does not know (which fails closed).
/// `token_keys(iss, kid)` does the same for the issuer of an agent token a signer presents (Signature-Key scheme `jwt`).
/// `max_age` limits how old the outermost signature may be; `None` is an audit of an old response.
pub fn verify_chain(response: &Response, request: &Request, keys: &dyn Fn(&str, &str) -> Option<[u8; 32]>, token_keys: TokenKeys, now: i64, max_age: Option<i64>) -> Result<Chain, String> {
    verify_chain_with(response, request, keys, token_keys, &|_| None, now, max_age)
}

/// `verify_chain`, also accepting a response with no Signature-Key header whose signatures name their keys by `keyid`. `keyid_keys` is
/// asked only then, and nothing is found unless the caller provides it.
pub fn verify_chain_with(response: &Response, request: &Request, keys: &dyn Fn(&str, &str) -> Option<[u8; 32]>, token_keys: TokenKeys, keyid_keys: KeyidKeys, now: i64, max_age: Option<i64>) -> Result<Chain, String> {
    verify(Profile::Body, response, request, keys, token_keys, keyid_keys, now, max_age)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn verify(profile: Profile, response: &Response, request: &Request, keys: &dyn Fn(&str, &str) -> Option<[u8; 32]>, token_keys: TokenKeys, keyid_keys: KeyidKeys, now: i64, max_age: Option<i64>) -> Result<Chain, String> {
    let h = response.headers;
    let (Some(input_text), Some(signature_text)) = (h.get("signature-input"), h.get("signature")) else { return Err("the response is not signed".into()) };
    let inputs = parse_dictionary(input_text).map_err(|e| format!("signature-input cannot be read ({e})"))?;
    let signatures = parse_dictionary(signature_text).map_err(|e| format!("signature cannot be read ({e})"))?;
    let received = match h.get("aauth-received-digest") { Some(t) => parse_dictionary(t).map_err(|e| format!("aauth-received-digest cannot be read ({e})"))?, None => vec![] };
    let signer_keys = match h.get("signature-key") { Some(t) => parse_dictionary(t).map_err(|e| format!("signature-key cannot be read ({e})"))?, None => vec![] };
    for m in &inputs { if !signatures.iter().any(|s| s.label == m.label) { return Err(format!("{} has no signature", m.label)); } }
    for s in &signatures { if !inputs.iter().any(|m| m.label == s.label) { return Err(format!("{} has a signature and no signature-input", s.label)); } }

    // 6.4: the one outermost signature, then each covered upstream signature back to the resource.
    let mut covered: HashMap<String, Vec<Cid>> = HashMap::new();
    let mut covered_by: HashMap<String, String> = HashMap::new();
    for m in &inputs {
        let ids = m.items.iter().map(component).collect::<Result<Vec<_>, _>>()?;
        let upstream: Vec<String> = ids.iter().filter(|c| c.name == "signature" && !c.req).filter_map(|c| c.key.clone()).collect();
        if upstream.len() > 1 { return Err(format!("{} covers more than one signature, so this is not a chain", m.label)); }
        for up in upstream {
            if !inputs.iter().any(|i| i.label == up) { return Err(format!("{} covers a signature ({up}) that is not on the response", m.label)); }
            if covered_by.contains_key(&up) { return Err(format!("signature {up} is covered twice")); }
            covered_by.insert(up, m.label.clone());
        }
        covered.insert(m.label.clone(), ids);
    }
    let outermost: Vec<&str> = inputs.iter().map(|m| m.label.as_str()).filter(|l| !covered_by.contains_key(*l)).collect();
    if outermost.is_empty() { return Err("every signature is covered by another: there is a cycle".into()); }
    if outermost.len() > 1 { return Err(format!("more than one outermost signature ({}): there must be exactly one chain", outermost.join(", "))); }
    let mut order: Vec<(String, Option<String>)> = Vec::new();
    let mut label = Some(outermost[0].to_string());
    while let Some(current) = label {
        let up = covered[&current].iter().find(|c| c.name == "signature" && !c.req).and_then(|c| c.key.clone());
        order.push((current, up.clone()));
        label = up;
    }
    if order.len() != inputs.len() { return Err("there are signatures outside the chain".into()); }

    let digest_header = match profile {
        Profile::Body => {
            let header = h.get("content-digest").ok_or("there is no content-digest")?;
            if *header != content_digest(response.body) { return Err("the body does not match its content-digest".into()); }
            header.clone()
        }
        // The body is checked field by field, by the caller, once the signatures have verified.
        Profile::Fields => String::new(),
    };
    let origin_components = if profile == Profile::Body { &ORIGIN_COMPONENTS } else { &FIELD_ORIGIN_COMPONENTS };
    // AAuth-Hidden is either one header for the whole list, which only one re-signer can speak for, or a Dictionary keyed by signer label,
    // where each re-signer covers its own member and there can be any number of them.
    let keyed = profile == Profile::Fields && covered.values().flatten().any(|c| c.name == "aauth-hidden" && c.key.is_some());
    let mut members: Vec<String> = Vec::new();
    if keyed {
        if covered.values().flatten().any(|c| c.name == "aauth-hidden" && c.key.is_none()) { return Err("aauth-hidden is covered both whole and by member".into()); }
        let text = h.get("aauth-hidden").ok_or("there is no aauth-hidden")?;
        members = parse_dictionary(text).map_err(|e| format!("aauth-hidden cannot be read ({e})"))?.into_iter().map(|m| m.label).collect();
        // A member nobody signed would be a declaration anyone could have added.
        for member in &members {
            let signed = order.iter().take(order.len() - 1).any(|(label, _)| label == member && covered[label].iter().any(|c| c.name == "aauth-hidden" && !c.req && c.key.as_deref() == Some(member)));
            if !signed { return Err(format!("aauth-hidden has an entry for {member} that {member} did not sign")); }
        }
    } else if profile == Profile::Fields {
        if order.len() > 2 { return Err("field digests support one re-signer".into()); }
        if order.len() == 1 && h.contains_key("aauth-hidden") { return Err("aauth-hidden is present and no re-signer signed it".into()); }
    }

    let mut hops = Vec::new();
    for (index, (label, upstream_label)) in order.iter().enumerate() {
        let is_origin = index == order.len() - 1;
        let ids = &covered[label];
        let names: Vec<String> = ids.iter().map(Cid::text).collect();
        let mut need: Vec<String> = Vec::new();
        if is_origin {
            need.extend(origin_components.iter().map(|n| Cid::new(n, false, None).text()));
            if let Some(signed) = &request.signed {
                let Some(bound) = ids.iter().find(|c| c.req && c.name == "signature").and_then(|c| c.key.clone()) else { return Err(format!("{label} does not cover the request's signature")) };
                check_request_signature(&bound, request, signed)?;
            } else {
                let bound: &[&str] = if names.contains(&Cid::new("@target-uri", true, None).text()) { &["@method", "@target-uri"] } else { &["@method", "@authority", "@path"] };
                need.extend(bound.iter().map(|n| Cid::new(n, true, None).text()));
                if request.signature.is_some() { need.push(Cid::new("signature", true, Some("sig")).text()); }
            }
        } else {
            need.push(Cid::new("signature", false, upstream_label.as_deref()).text());
            if profile == Profile::Body {
                need.push(Cid::new("aauth-received-digest", false, Some(label)).text());
                need.extend(ORIGIN_COMPONENTS.iter().map(|n| Cid::new(n, false, None).text()));
            } else {
                need.extend(["@status", "content-type"].iter().map(|n| Cid::new(n, false, None).text()));
                if !keyed { need.push(Cid::new("aauth-hidden", false, None).text()); }
                else if members.contains(label) { need.push(Cid::new("aauth-hidden", false, Some(label)).text()); }
            }
        }
        let missing: Vec<&String> = need.iter().filter(|n| !names.contains(n)).collect();
        if !missing.is_empty() { return Err(format!("{label} does not cover {}", missing.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", "))); }
        // The digest this signature was made over: the current one for the outermost, else the one the next signer recorded as received.
        let digest_for = if index == 0 || profile == Profile::Fields {
            digest_header.clone()
        } else {
            let next = &order[index - 1].0;
            received.iter().find(|m| &m.label == next).and_then(text_of).map(String::from).ok_or_else(|| format!("{next} recorded no received digest, so {label} cannot be rebuilt"))?
        };
        let entry = received.iter().find(|m| &m.label == label);
        if !is_origin && profile == Profile::Body && entry.is_none() { return Err(format!("{label} is an intermediary and has no AAuth-Received-Digest entry")); }
        let input = inputs.iter().find(|m| &m.label == label).expect("a label in the order is an input");
        let Some(Bare::Int(created)) = param(&input.params, "created") else { return Err(format!("{label} has no created time")) };
        let by_keyid = match (h.contains_key("signature-key"), param(&input.params, "keyid")) {
            (false, Some(Bare::Str(kid))) => keyid_keys(kid).map(|found| (kid.clone(), found)),
            _ => None,
        };
        let item = match (&by_keyid, signer_keys.iter().find(|m| &m.label == label).and_then(|m| m.items.first())) {
            (Some(_), _) => None,
            (None, Some(item)) => Some(item),
            (None, None) => return Err(format!("{label} has no Signature-Key")),
        };
        let string_param = |name: &str| match item.and_then(|item| param(&item.params, name)) { Some(Bare::Str(s)) => Some(s.clone()), _ => None };
        let (id, kid, issuer, public) = if let Some((kid, found)) = by_keyid {
            if is_origin && !found.resource { return Err(format!("the chain does not end at the resource: {kid} is not a resource key")); }
            (Some(found.id), Some(kid), None, found.public)
        } else if matches!(item.map(|i| &i.value), Some(Bare::Token(scheme)) if scheme == "jwt") {
            let Some(jwt) = string_param("jwt") else { return Err(format!("{label}'s Signature-Key says jwt and carries no token")) };
            let (sub, iss, public) = agent_token_signer(&jwt, *created, token_keys, label)?;
            (Some(sub), None, Some(iss), public)
        } else {
            let (id, kid) = (string_param("id"), string_param("kid"));
            let public = match (&id, &kid) { (Some(id), Some(kid)) => keys(id, kid), _ => None };
            let Some(public) = public else { return Err(format!("{label} is signed by {}, whose key is not known", id.as_deref().unwrap_or("an unknown signer"))) };
            (id, kid, None, public)
        };
        if *created > now + 60 { return Err(format!("{label} is signed in the future")); }
        if let (0, Some(max)) = (index, max_age) { if now - created > max { return Err(format!("{label} is not recent")); } }
        let base = base_of(ids, &input.raw, response, request, &digest_for)?;
        let sig_member = signatures.iter().find(|m| &m.label == label).expect("checked above");
        let Some(Bare::Bytes(encoded)) = sig_member.items.first().map(|i| &i.value) else { return Err(format!("{label}'s signature is not a byte sequence")) };
        let bytes = B64.decode(encoded).map_err(|_| format!("{label}'s signature is not base64"))?;
        let verified = VerifyingKey::from_bytes(&public).ok().zip(Signature::from_slice(&bytes).ok()).map(|(key, sig)| key.verify(base.as_bytes(), &sig).is_ok()).unwrap_or(false);
        if !verified { return Err(format!("{label}'s signature does not match what it covers")); }
        let (received_digest, mod_class) = match entry {
            Some(e) if !is_origin => (text_of(e).map(String::from), match e.items.first().and_then(|i| param(&i.params, "mod")) { Some(Bare::Token(t)) | Some(Bare::Str(t)) => Some(t.clone()), _ => None }),
            _ => (None, None),
        };
        let changed = !is_origin && profile == Profile::Body && received_digest.as_deref() != Some(digest_for.as_str());
        hops.push(Hop { label: label.clone(), signer_id: id.unwrap_or_default(), issuer, kid: kid.unwrap_or_default(), created: *created, is_origin, digest: digest_for, received_digest, mod_class, changed });
    }
    hops.reverse();
    Ok(Chain { outer: order[0].0.clone(), hops })
}
