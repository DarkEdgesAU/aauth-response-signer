//! Signs a response as an intermediary does in section 6 of the AAuth response-signing draft.
//!
//! `sign` is plain Rust with no proxy dependency, so it is tested on the host against the reference implementation's vectors
//! (`vectors/cases.json`, made by `vectors/make-vectors.mjs`). `plugin` is the Envoy glue and builds for wasm only.
pub mod chain;
pub mod fields;
pub mod fields_profile;
pub mod key_log;
pub mod key_record;
pub mod policy;
pub mod redact;
pub mod sign;

#[cfg(all(target_arch = "wasm32", target_os = "wasi"))]
mod plugin;
