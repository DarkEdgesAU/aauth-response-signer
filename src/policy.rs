//! Whether a change an intermediary made was permitted: the question section 7 of the response-signing draft leaves to policy. A chain
//! that verifies says who produced each version and nothing about this, so it is a separate decision with a separate answer.
//!
//! What changed has to come from somewhere, because the chain carries only a digest and a class the intermediary chose for itself:
//! - `Evidence::Stated`: the caller is told which fields changed (the shared test cases do this). The answer is only as good as that statement.
//! - `Evidence::Original`: the caller has the body the intermediary received. It is checked against the digest the intermediary signed
//!   for, and the changed fields are worked out from the two bodies. An intermediary that calls a rewrite a redaction is caught here.
use crate::chain::{Chain, Hop};
use crate::sign::content_digest;
use serde_json::Value;

/// One permission: the signer with this key id may make changes of this class to these fields (JSON pointers, a field and all below it).
pub struct Grant {
    pub kid: String,
    pub may: String,
    pub fields: Vec<String>,
}

pub enum Evidence<'a> {
    Stated(&'a [String]),
    Original { received: &'a [u8], produced: &'a [u8] },
}

#[derive(Debug, PartialEq)]
pub enum Decision {
    Permit,
    Refuse(&'static str),
}

/// The answer for a policy that may also be unable to decide, with the changed fields when they were worked out from the bodies.
#[derive(Debug, PartialEq)]
pub enum Assessment {
    Permit { changed: Option<Vec<String>> },
    Refuse { reason: &'static str, changed: Option<Vec<String>> },
    Indeterminate(&'static str),
}

fn allowed(grants: &[Grant], kid: &str, class: &str, field: &str) -> bool {
    grants.iter().any(|g| g.kid == kid && g.may == class && g.fields.iter().any(|granted| covers(granted, field)))
}

/// May the intermediary that signed `label` have produced `produced`? With the body it received, the changed fields are worked out and
/// every one must be granted. Without it, a policy that requires independent verification cannot decide, and one that does not falls
/// back on the fields the caller was told about.
pub fn assess(chain: &Chain, label: &str, received: Option<&[u8]>, produced: &[u8], stated: &[String], grants: &[Grant], require_independent: bool) -> Assessment {
    let refuse = |reason| Assessment::Refuse { reason, changed: None };
    let Some(received) = received else {
        if require_independent { return Assessment::Indeterminate("received_body_unavailable"); }
        return match decide(chain, label, Evidence::Stated(stated), grants) {
            Decision::Permit => Assessment::Permit { changed: None },
            Decision::Refuse(reason) => refuse(reason),
        };
    };
    let Some(hop) = chain.hops.iter().find(|hop| hop.label == label && !hop.is_origin) else { return refuse("signer_not_in_chain") };
    let class = match hop.mod_class.as_deref() {
        Some(class @ ("redact" | "narrow")) => class,
        _ => return refuse("redaction_not_declared"),
    };
    if hop.received_digest.as_deref() != Some(content_digest(received).as_str()) { return refuse("original_is_not_what_was_received"); }
    if hop.digest != content_digest(produced) { return refuse("body_is_not_what_was_signed"); }
    let (Ok(before), Ok(after)) = (serde_json::from_slice::<Value>(received), serde_json::from_slice::<Value>(produced)) else { return refuse("change_cannot_be_read") };
    let (mut changed, mut added) = (vec![], false);
    differences(&before, &after, "", &mut changed, &mut added);
    changed.sort();
    if added || !changed.iter().all(|field| allowed(grants, &hop.kid, class, field)) {
        return Assessment::Refuse { reason: "change_outside_authorized_fields", changed: Some(changed) };
    }
    Assessment::Permit { changed: Some(changed) }
}

/// May this intermediary have hidden these fields? For a response signed with field digests, where `hidden` comes from verification.
pub fn assess_hidden(chain: &Chain, hidden: &[String], grants: &[Grant]) -> Assessment {
    // With more than one intermediary this list does not say who hid what: use `assess_hidden_by`.
    if chain.hops.iter().filter(|hop| !hop.is_origin).count() > 1 { return Assessment::Refuse { reason: "hider_not_identified", changed: None }; }
    let Some(hop) = chain.hops.iter().find(|hop| !hop.is_origin) else { return Assessment::Refuse { reason: "signer_not_in_chain", changed: None } };
    if hidden.iter().all(|field| allowed(grants, &hop.kid, "redact", field)) { Assessment::Permit { changed: None } } else { Assessment::Refuse { reason: "redaction_not_authorized", changed: None } }
}

/// The same for `AAuth-Hidden` keyed by signer label: each signer needs permission for each field it declared and that was hidden.
pub fn assess_hidden_by(chain: &Chain, hidden: &[String], hidden_by: &[(String, Vec<String>)], grants: &[Grant]) -> Assessment {
    let refuse = |reason| Assessment::Refuse { reason, changed: None };
    for field in hidden {
        let mut declarers = hidden_by.iter().filter(|(_, fields)| fields.contains(field)).peekable();
        if declarers.peek().is_none() { return refuse("redaction_not_declared"); }
        for (label, _) in declarers {
            let Some(hop) = chain.hops.iter().find(|hop| !hop.is_origin && &hop.label == label) else { return refuse("signer_not_in_chain") };
            if !allowed(grants, &hop.kid, "redact", field) { return refuse("redaction_not_authorized"); }
        }
    }
    Assessment::Permit { changed: None }
}

fn escape(key: &str) -> String { key.replace('~', "~0").replace('/', "~1") }

/// JSON pointers of everything that differs, and whether anything was added that was not there before.
fn differences(before: &Value, after: &Value, at: &str, changed: &mut Vec<String>, added: &mut bool) {
    match (before, after) {
        (Value::Object(b), Value::Object(a)) => {
            for (key, old) in b {
                let path = format!("{at}/{}", escape(key));
                match a.get(key) {
                    Some(new) => differences(old, new, &path, changed, added),
                    None => changed.push(path),
                }
            }
            for key in a.keys().filter(|key| !b.contains_key(*key)) {
                changed.push(format!("{at}/{}", escape(key)));
                *added = true;
            }
        }
        (Value::Array(b), Value::Array(a)) if b.len() == a.len() => {
            for (i, (old, new)) in b.iter().zip(a).enumerate() { differences(old, new, &format!("{at}/{i}"), changed, added); }
        }
        _ => if before != after { changed.push(at.to_string()) },
    }
}

fn covers(granted: &str, field: &str) -> bool { field == granted || field.strip_prefix(granted).is_some_and(|rest| rest.starts_with('/')) }

/// May the intermediary that signed `label` have made this change? `chain` is a chain that verified.
pub fn decide(chain: &Chain, label: &str, evidence: Evidence, grants: &[Grant]) -> Decision {
    let Some(hop): Option<&Hop> = chain.hops.iter().find(|hop| hop.label == label && !hop.is_origin) else { return Decision::Refuse("signer_not_in_chain") };
    let class = match hop.mod_class.as_deref() {
        Some(class @ ("redact" | "narrow")) => class,
        _ => return Decision::Refuse("redaction_not_declared"),
    };
    let fields = match evidence {
        Evidence::Stated(fields) => fields.to_vec(),
        Evidence::Original { received, produced } => {
            if hop.received_digest.as_deref() != Some(content_digest(received).as_str()) { return Decision::Refuse("original_is_not_what_was_received"); }
            if hop.digest != content_digest(produced) { return Decision::Refuse("body_is_not_what_was_signed"); }
            let (Ok(before), Ok(after)) = (serde_json::from_slice::<Value>(received), serde_json::from_slice::<Value>(produced)) else { return Decision::Refuse("change_cannot_be_read") };
            let (mut changed, mut added) = (vec![], false);
            differences(&before, &after, "", &mut changed, &mut added);
            if added { return Decision::Refuse("field_added"); }
            changed
        }
    };
    let allowed = |field: &String| grants.iter().any(|g| g.kid == hop.kid && g.may == class && g.fields.iter().any(|granted| covers(granted, field)));
    if fields.iter().all(allowed) { Decision::Permit } else { Decision::Refuse("redaction_not_authorized") }
}
