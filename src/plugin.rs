//! The Envoy side. A response filter cannot add a signature header after the body (the headers have gone), so the module takes the request,
//! calls the inner route itself and answers with its own reply (docs/response-signing-design.md, section 1).
//!
//! Step 2: it verifies the upstream chain (a response that does not verify is refused, never changed or signed), redacts the configured
//! fields of a JSON body, and signs. GET only, with the client's request signature not yet passed to the origin (step 3).
use crate::chain::{unlisted_signer, verify_chain, Request, Response};
use crate::redact::remove_paths;
use crate::sign::{hex32, sign_layer, token_valid_at, Layer, Upstream};
use proxy_wasm::traits::*;
use proxy_wasm::types::*;
use serde::Deserialize;
use std::collections::HashMap;
use std::time::{Duration, UNIX_EPOCH};

/// What the filter is configured with: one entry for each signing route, by the id in the route's name (`sign:<id>`).
#[derive(Deserialize, Clone)]
struct Plugin {
    routes: HashMap<String, Config>,
}

#[derive(Deserialize, Clone)]
struct Config {
    /// The cluster that reaches the inner route.
    cluster: String,
    label: String,
    /// Who signs and which key, when the signature is attributed by a key at a jwks_uri. Not used when `agent_token` is set.
    #[serde(default)]
    signer_id: String,
    #[serde(default)]
    kid: String,
    /// The signing identity's agent token (docs/response-signing-identity.md): the signature is then attributed to the token's agent, and
    /// the module refuses to sign once the token has expired (the gateway refreshes it before that).
    agent_token: Option<String>,
    seed_hex: String,
    mod_class: Option<String>,
    #[serde(default = "five_seconds")]
    timeout_ms: u64,
    /// The upstream signers this route trusts. A signer not listed fails closed.
    #[serde(default)]
    trusted_keys: Vec<TrustedKey>,
    /// The agent providers whose tokens an upstream signer may present, with the signers accepted from each. An issuer or a signer not
    /// listed fails closed: a provider vouches for many agents, and only the ones named may stand for this upstream.
    #[serde(default)]
    trusted_issuers: Vec<TrustedIssuer>,
    /// How old the outermost upstream signature may be, in seconds.
    #[serde(default = "five_minutes")]
    max_age_secs: i64,
    /// Fields to remove from a JSON body (dot paths, `*` for all). Needs a declared class of redact or narrow.
    #[serde(default)]
    redact: Vec<String>,
    /// What the origin saw as its request, when the inner route changes it. The default is what the client sent.
    origin_authority: Option<String>,
    origin_path_from: Option<String>,
    origin_path_to: Option<String>,
}
#[derive(Deserialize, Clone)]
struct TrustedKey { id: String, kid: String, public_key_hex: String }
#[derive(Deserialize, Clone)]
struct TrustedIssuer { iss: String, #[serde(default)] kid: Option<String>, public_key_hex: String, #[serde(default)] subjects: Vec<String> }
fn five_minutes() -> i64 { 300 }
fn five_seconds() -> u64 { 5000 }

proxy_wasm::main! {{
    proxy_wasm::set_log_level(LogLevel::Info);
    proxy_wasm::set_root_context(|_| -> Box<dyn RootContext> { Box::new(Root { plugin: None }) });
}}

struct Root { plugin: Option<Plugin> }
impl Context for Root {}
impl RootContext for Root {
    fn on_configure(&mut self, _size: usize) -> bool {
        let Some(bytes) = self.get_plugin_configuration() else { log::error!("response-signer: no configuration"); return false };
        match serde_json::from_slice::<Plugin>(&bytes) {
            Ok(plugin) => match plugin.routes.iter().try_for_each(|(id, config)| check(config).map_err(|why| format!("route {id}: {why}"))) {
                Ok(()) => { self.plugin = Some(plugin); true }
                Err(why) => { log::error!("response-signer: {why}"); false }
            },
            Err(why) => { log::error!("response-signer: configuration: {why}"); false }
        }
    }
    fn get_type(&self) -> Option<ContextType> { Some(ContextType::HttpContext) }
    fn create_http_context(&self, _id: u32) -> Option<Box<dyn HttpContext>> { Some(Box::new(Hop { plugin: self.plugin.clone(), config: None, client: None })) }
}

/// A configuration that cannot sign correctly is refused at load, not discovered by a caller.
fn check(config: &Config) -> Result<(), String> {
    hex32(&config.seed_hex)?;
    if config.trusted_keys.is_empty() && config.trusted_issuers.is_empty() { return Err("no trusted upstream keys".into()); }
    if config.agent_token.is_none() && (config.signer_id.is_empty() || config.kid.is_empty()) { return Err("a route without an agent token needs a signer_id and a kid".into()); }
    if let Some(token) = &config.agent_token { token_valid_at(token, 0).map(|_| ()).or_else(|why| if why.contains("expired") { Ok(()) } else { Err(why) })?; }
    for issuer in &config.trusted_issuers { if issuer.subjects.is_empty() { return Err(format!("no signer is named for the issuer {}", issuer.iss)); } }
    for issuer in &config.trusted_issuers { hex32(&issuer.public_key_hex).map_err(|_| format!("the key for {} is not 64 hex characters", issuer.iss))?; }
    for key in &config.trusted_keys { hex32(&key.public_key_hex).map_err(|_| format!("the key for {} is not 64 hex characters", key.id))?; }
    if !config.redact.is_empty() && !matches!(config.mod_class.as_deref(), Some("redact") | Some("narrow")) {
        return Err("a route that removes fields must declare redact or narrow".into());
    }
    Ok(())
}

struct Hop { plugin: Option<Plugin>, config: Option<Config>, client: Option<(String, String, String)> }

impl Hop {
    /// Fail closed: nothing from the upstream is forwarded.
    fn refuse(&self, status: u32, code: &str, reason: &str) -> Action {
        log::error!("response-signer: {code}: {reason}");
        let body = format!("{{\"error\":\"{code}\",\"error_description\":\"{}\"}}", reason.replace('"', "'"));
        self.send_http_response(status, vec![("content-type", "application/json")], Some(body.as_bytes()));
        Action::Pause
    }
}

impl Context for Hop {
    fn on_http_call_response(&mut self, _token: u32, _count: usize, body_size: usize, _trailers: usize) {
        let (Some(config), Some((_, full_path, authority))) = (self.config.clone(), self.client.clone()) else { self.refuse(502, "SIGNER_NOT_CONFIGURED", "no signing configuration"); return };
        let headers: HashMap<String, String> = self.get_http_call_response_headers().into_iter().map(|(k, v)| (k.to_lowercase(), v)).collect();
        let body = self.get_http_call_response_body(0, body_size).unwrap_or_default();
        let Some(status) = headers.get(":status").and_then(|s| s.parse::<u16>().ok()) else { self.refuse(502, "UPSTREAM_UNAVAILABLE", "the upstream did not answer"); return };
        let now = self.get_current_time().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or_default();

        // Verify first (6.3): nothing is changed or signed on top of a response whose own chain does not hold.
        // The origin signs @path, which has no query string.
        let path = full_path.split('?').next().unwrap_or("/").to_string();
        let seen_path = match (&config.origin_path_from, &config.origin_path_to) {
            (Some(from), Some(to)) if path.starts_with(from.as_str()) => format!("{to}{}", &path[from.len()..]),
            _ => path.clone(),
        };
        let seen_path = if seen_path.is_empty() { "/".to_string() } else { seen_path };
        let seen_authority = config.origin_authority.clone().unwrap_or(authority);
        let request = Request { method: "GET", authority: &seen_authority, path: &seen_path, signature: None, target_uri: None, signed: None };
        let keys = |id: &str, kid: &str| config.trusted_keys.iter().find(|k| k.id == id && k.kid == kid).and_then(|k| hex32(&k.public_key_hex).ok());
        let token_keys = |iss: &str, kid: Option<&str>| config.trusted_issuers.iter().find(|i| i.iss == iss && i.kid.as_deref().is_none_or(|k| Some(k) == kid)).and_then(|i| hex32(&i.public_key_hex).ok());
        let chain = match verify_chain(&Response { status, headers: &headers, body: &body }, &request, &keys, &token_keys, now as i64, Some(config.max_age_secs)) {
            Ok(chain) => chain,
            Err(why) => { self.refuse(502, "UPSTREAM_CHAIN_INVALID", &why); return }
        };
        let listed = |iss: &str, sub: &str| config.trusted_issuers.iter().any(|i| i.iss == iss && i.subjects.iter().any(|s| s == sub));
        if let Some(hop) = unlisted_signer(&chain, &listed) {
            self.refuse(502, "UPSTREAM_CHAIN_INVALID", &format!("{} is not a signer this route accepts from its issuer", hop.signer_id)); return
        }

        // Failing closed: a gateway whose identity has expired does not sign, and does not pass the response on unsigned either.
        if let Some(token) = &config.agent_token {
            if let Err(why) = token_valid_at(token, now as i64) { self.refuse(502, "SIGNING_IDENTITY_UNAVAILABLE", &why); return }
        }
        let content_type = headers.get("content-type").map(String::as_str).unwrap_or_default();
        let new_body = if config.redact.is_empty() {
            body.clone()
        } else if !content_type.starts_with("application/json") && !content_type.contains("+json") {
            self.refuse(502, "NOT_REDACTABLE", "only a JSON body can be redacted"); return
        } else {
            match remove_paths(&body, &config.redact) { Ok(b) => b, Err(why) => { self.refuse(502, "NOT_REDACTABLE", &why); return } }
        };
        let get = |name: &str| headers.get(name).map(String::as_str).unwrap_or_default();
        let upstream = Upstream { status, content_type, content_digest: get("content-digest"), signature: get("signature"), signature_input: get("signature-input"), signature_key: get("signature-key"), received_digest: headers.get("aauth-received-digest").map(String::as_str), outer: &chain.outer };
        let layer = Layer { label: &config.label, signer_id: &config.signer_id, kid: &config.kid, agent_token: config.agent_token.as_deref(), seed: hex32(&config.seed_hex).unwrap_or([0; 32]), created: now, mod_class: config.mod_class.as_deref() };
        match sign_layer(&upstream, &layer, &new_body) {
            Ok(signed) => {
                let mut out: Vec<(String, String)> = vec![("content-type".into(), content_type.to_string())];
                out.extend(signed);
                let borrowed: Vec<(&str, &str)> = out.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
                self.send_http_response(status as u32, borrowed, Some(&new_body));
            }
            Err(why) => { self.refuse(502, "SIGNING_FAILED", &why); }
        }
    }
}

/// Headers the module does not forward to the inner route: framing, and the one that names the route.
const NOT_FORWARDED: [&str; 8] = ["host", "content-length", "transfer-encoding", "connection", "keep-alive", "upgrade", "te", "x-aigw-inner"];

impl HttpContext for Hop {
    fn on_http_request_headers(&mut self, _n: usize, end_of_stream: bool) -> Action {
        // Only a route the gateway named `sign:<id>` is a signing route. The name is the gateway's, not something a caller can set.
        let name = self.get_property(vec!["xds", "route_name"]).and_then(|b| String::from_utf8(b).ok()).unwrap_or_default();
        let Some(id) = name.strip_prefix("sign:") else { return Action::Continue };
        let Some(config) = self.plugin.as_ref().and_then(|p| p.routes.get(id)).cloned() else { return self.refuse(502, "SIGNER_NOT_CONFIGURED", "no signing configuration for this route") };
        self.config = Some(config.clone());
        if !end_of_stream { return self.refuse(501, "REQUEST_BODY_UNSUPPORTED", "request bodies are not supported yet"); }
        let method = self.get_http_request_header(":method").unwrap_or_else(|| "GET".into());
        let path = self.get_http_request_header(":path").unwrap_or_else(|| "/".into());
        let authority = self.get_http_request_header(":authority").unwrap_or_default();
        self.client = Some((method.clone(), path.clone(), authority.clone()));
        let forwarded: Vec<(String, String)> = self.get_http_request_headers().into_iter().filter(|(k, _)| !k.starts_with(':') && !NOT_FORWARDED.contains(&k.to_lowercase().as_str())).collect();
        let mut headers: Vec<(&str, &str)> = vec![(":method", &method), (":path", &path), (":authority", &authority), ("x-aigw-inner", id)];
        headers.extend(forwarded.iter().map(|(k, v)| (k.as_str(), v.as_str())));
        match self.dispatch_http_call(&config.cluster, headers, None, vec![], Duration::from_millis(config.timeout_ms)) {
            Ok(_) => Action::Pause,
            Err(why) => self.refuse(502, "UPSTREAM_UNAVAILABLE", &format!("{why:?}")),
        }
    }
}
