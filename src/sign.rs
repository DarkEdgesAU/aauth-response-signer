//! One signature layer over an upstream response. Mirrors `proxyResign` in our JavaScript reference implementation.
//!
//! Step 1 only: the upstream chain is taken as given. Verifying it (6.3, 6.4) is step 2, and until then nothing here may be exposed to a
//! caller as a verified result.
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};

pub const MODS: [&str; 3] = ["none", "redact", "narrow"];

/// `sha-256=:<base64>:`, the Content-Digest of a body (RFC 9530).
pub fn content_digest(body: &[u8]) -> String {
    format!("sha-256=:{}:", B64.encode(Sha256::digest(body)))
}

/// The text of one member of a structured-field dictionary, after `label=` and including its parameters. Splits on commas that are
/// not inside a string, a byte sequence or an inner list.
pub fn member<'a>(dictionary: &'a str, label: &str) -> Option<&'a str> {
    let mut start = 0;
    let (mut quoted, mut bytes, mut depth, mut escaped) = (false, false, 0i32, false);
    let mut pieces = Vec::new();
    for (at, c) in dictionary.char_indices() {
        if quoted {
            if escaped { escaped = false; } else if c == '\\' { escaped = true; } else if c == '"' { quoted = false; }
            continue;
        }
        match c {
            '"' => quoted = true,
            ':' => bytes = !bytes,
            '(' if !bytes => depth += 1,
            ')' if !bytes => depth -= 1,
            ',' if !bytes && depth == 0 => { pieces.push(&dictionary[start..at]); start = at + 1; }
            _ => {}
        }
    }
    pieces.push(&dictionary[start..]);
    pieces.into_iter().find_map(|piece| {
        let piece = piece.trim();
        let (key, raw) = piece.split_once('=')?;
        (key == label).then_some(raw)
    })
}

/// The labels of a dictionary, in order.
pub fn labels(dictionary: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut rest = dictionary;
    // A label is a token before `=` at the start of a member; walk members with `member` by trying each label as it appears.
    while let Some(eq) = rest.find('=') {
        let key = rest[..eq].trim().trim_start_matches(',').trim();
        if key.is_empty() { break; }
        found.push(key.to_string());
        match member(rest, key) {
            Some(raw) => {
                let after = rest.find(raw).map(|i| i + raw.len()).unwrap_or(rest.len());
                rest = rest[after..].trim_start_matches([' ', ',']);
            }
            None => break,
        }
    }
    found
}

pub struct Upstream<'a> {
    pub status: u16,
    pub content_type: &'a str,
    /// The `content-digest` the upstream response carried: what this layer records as received.
    pub content_digest: &'a str,
    pub signature: &'a str,
    pub signature_input: &'a str,
    pub signature_key: &'a str,
    /// An `aauth-received-digest` header already on the upstream response, if an earlier intermediary added one.
    pub received_digest: Option<&'a str>,
    /// The label of the outermost upstream signature, which this layer covers.
    pub outer: &'a str,
}

pub struct Layer<'a> {
    pub label: &'a str,
    pub signer_id: &'a str,
    pub kid: &'a str,
    /// The agent token the signer presents (Signature-Key scheme `jwt`), instead of naming a key at a jwks_uri. Then there is no keyid.
    pub agent_token: Option<&'a str>,
    pub seed: [u8; 32],
    pub created: u64,
    /// The class declared: none, redact or narrow. `None` records no class.
    pub mod_class: Option<&'a str>,
}

/// The headers this layer sets or replaces: `content-digest`, `signature-input`, `signature`, `signature-key` and
/// `aauth-received-digest`. Everything else on the response is left as it was.
pub fn sign_layer(upstream: &Upstream, layer: &Layer, new_body: &[u8]) -> Result<Vec<(String, String)>, String> {
    if let Some(class) = layer.mod_class {
        if !MODS.contains(&class) { return Err(format!("{class} is not a modification class")); }
    }
    if member(upstream.signature_input, layer.label).is_some() { return Err(format!("label {} is already used", layer.label)); }
    let upstream_signature = member(upstream.signature, upstream.outer).ok_or_else(|| format!("the upstream has no signature {}", upstream.outer))?;

    let own = content_digest(new_body);
    let entry_value = format!("\"{}\"{}", upstream.content_digest, layer.mod_class.map(|c| format!(";mod={c}")).unwrap_or_default());
    let received = match upstream.received_digest {
        Some(existing) if !existing.trim().is_empty() => format!("{existing}, {}={entry_value}", layer.label),
        _ => format!("{}={entry_value}", layer.label),
    };

    let ids = [
        format!("\"signature\";key=\"{}\"", upstream.outer),
        format!("\"aauth-received-digest\";key=\"{}\"", layer.label),
        "\"content-digest\"".to_string(),
        "\"content-type\"".to_string(),
        "\"@status\"".to_string(),
    ];
    let keyid = if layer.agent_token.is_some() { String::new() } else { format!(";keyid=\"{}\"", layer.kid) };
    let params = format!("({});created={}{keyid}", ids.join(" "), layer.created);
    let base = [
        format!("{}: {upstream_signature}", ids[0]),
        format!("{}: {entry_value}", ids[1]),
        format!("{}: {own}", ids[2]),
        format!("{}: {}", ids[3], upstream.content_type.trim()),
        format!("{}: {}", ids[4], upstream.status),
        format!("\"@signature-params\": {params}"),
    ]
    .join("\n");
    let signature = SigningKey::from_bytes(&layer.seed).sign(base.as_bytes());

    let append = |existing: &str, member: String| if existing.is_empty() { member } else { format!("{existing}, {member}") };
    Ok(vec![
        ("content-digest".into(), own),
        ("signature-input".into(), append(upstream.signature_input, format!("{}={params}", layer.label))),
        ("signature".into(), append(upstream.signature, format!("{}=:{}:", layer.label, B64.encode(signature.to_bytes())))),
        ("signature-key".into(), append(upstream.signature_key, match layer.agent_token {
            Some(jwt) => format!("{}=jwt;jwt=\"{jwt}\"", layer.label),
            None => format!("{}=jwks_uri;id=\"{}\";kid=\"{}\"", layer.label, layer.signer_id, layer.kid),
        })),
        ("aauth-received-digest".into(), received),
    ])
}

/// Whether an agent token is good at `now`: it has an `exp` that has not passed, and no `nbf` still ahead. Reads the claims only; the token
/// came from the gateway's own agent provider and is not re-verified here (an upstream's token is, in chain.rs).
pub fn token_valid_at(jwt: &str, now: i64) -> Result<(), String> {
    let claims = jwt.split('.').nth(1).and_then(|part| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(part).ok())
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok()).ok_or("the signing identity's agent token cannot be read")?;
    let exp = claims["exp"].as_i64().ok_or("the signing identity's agent token has no expiry")?;
    if now >= exp { return Err("the signing identity's agent token has expired".into()); }
    if let Some(nbf) = claims["nbf"].as_i64() { if now < nbf { return Err("the signing identity's agent token is not yet valid".into()); } }
    Ok(())
}

pub fn hex32(text: &str) -> Result<[u8; 32], String> {
    if text.len() != 64 { return Err("a signing seed is 64 hex characters".into()); }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).map_err(|_| "the signing seed is not hex".to_string())?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn members_are_found_by_label_whatever_they_hold() {
        let dictionary = r#"origin=:AAAA:, gw="sha-256=:x,y:";mod=redact, c=("a" "b");created=1"#;
        assert_eq!(member(dictionary, "origin"), Some(":AAAA:"));
        assert_eq!(member(dictionary, "gw"), Some(r#""sha-256=:x,y:";mod=redact"#));
        assert_eq!(member(dictionary, "c"), Some(r#"("a" "b");created=1"#));
        assert_eq!(member(dictionary, "missing"), None);
    }

    #[test]
    fn a_used_label_and_an_unknown_class_are_refused() {
        let up = Upstream { status: 200, content_type: "application/json", content_digest: "sha-256=:a:", signature: "origin=:AA:", signature_input: "origin=(\"@status\");created=1", signature_key: "origin=jwks_uri", received_digest: None, outer: "origin" };
        let layer = |label, mod_class| Layer { label, signer_id: "https://g.example", kid: "g", agent_token: None, seed: [1; 32], created: 2, mod_class };
        assert!(sign_layer(&up, &layer("origin", None), b"x").unwrap_err().contains("already used"));
        assert!(sign_layer(&up, &layer("gw", Some("rewrite")), b"x").unwrap_err().contains("not a modification class"));
        assert!(sign_layer(&Upstream { outer: "nope", ..up }, &layer("gw", None), b"x").unwrap_err().contains("no signature nope"));
    }

    fn token(claims: &str) -> String { format!("e30.{}.c2ln", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(claims)) }

    #[test]
    fn an_expired_or_unreadable_token_is_not_good_to_sign_with() {
        assert!(token_valid_at(&token(r#"{"exp":100}"#), 99).is_ok());
        assert!(token_valid_at(&token(r#"{"exp":100}"#), 100).unwrap_err().contains("expired"));
        assert!(token_valid_at(&token(r#"{"exp":100,"nbf":50}"#), 10).unwrap_err().contains("not yet valid"));
        assert!(token_valid_at(&token(r#"{}"#), 1).unwrap_err().contains("no expiry"));
        assert!(token_valid_at("nonsense", 1).unwrap_err().contains("cannot be read"));
    }

    #[test]
    fn seeds_are_hex() {
        assert_eq!(hex32(&"02".repeat(32)).unwrap(), [2u8; 32]);
        assert!(hex32("zz").is_err());
        assert!(hex32(&"zz".repeat(32)).is_err());
    }
}
