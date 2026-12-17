# aauth-response-signer

[![Test](https://github.com/DarkEdgesAU/aauth-response-signer/actions/workflows/test.yml/badge.svg)](https://github.com/DarkEdgesAU/aauth-response-signer/actions/workflows/test.yml)

A Rust implementation of AAuth response signing through intermediaries: it verifies a chain of signatures from an origin through one or more
proxies, adds a proxy's own signature layer, and decides whether a change a proxy made was permitted. It is the response signer of an AI gateway,
and builds as a proxy-wasm module for Envoy.

**Test results: [TEST-REPORT.md](TEST-REPORT.md)**, including a run of the shared test cases from
[stafordtituss/amep `interop-aauth-response`](https://github.com/stafordtituss/amep/tree/interop-aauth-response): all 25 cases, 31 of 31 results as expected.

**See it run: [interactive replay](https://darkedgesau.github.io/aauth-response-signer/)** of an agent getting permission and verifying a response that came back
through two proxies, with this library running in the browser. There is a written [walkthrough](replay/WALKTHROUGH.md) to go with it.

## Where to look

| File | What it does |
|---|---|
| [`src/chain.rs`](src/chain.rs) | Verifies a response's signature chain back to the origin |
| [`src/fields_profile.rs`](src/fields_profile.rs) | Verifies a response signed with salted per-field digests, where a proxy may hide fields |
| [`src/key_record.rs`](src/key_record.rs) | Finds the key for an old signature from what the agent stored, after the resource has rotated it out |
| [`src/key_log.rs`](src/key_log.rs) | Finds that key from a receipt out of a transparency log of the resource's key sets, checking inclusion and consistency proofs (RFC 9162) |
| [`src/sign.rs`](src/sign.rs) | Adds an intermediary's signature layer, with `AAuth-Received-Digest` |
| [`src/policy.rs`](src/policy.rs) | Section 7: may this signer make this change, to these fields? |
| [`src/redact.rs`](src/redact.rs) | Removes configured fields from a JSON body |
| [`src/fields.rs`](src/fields.rs) | The Structured Fields parsing the above needs |
| [`src/plugin.rs`](src/plugin.rs) | The proxy-wasm module for Envoy |

## Running it

Docker and Node are the only requirements.

```sh
# our tests, then the wasm module for Envoy (target/response_signer.wasm)
node build.mjs

# the shared AAuth test cases, from a checkout of stafordtituss/amep
node conformance.mjs <checkout>/interop/aauth-response-signing
```

GitHub Actions runs both on every push and pull request, with a report of each test case on the run's summary page, taking the shared test cases from the latest commit of their `interop-aauth-response` branch.

The test cases are not copied into this repository. `conformance.mjs` mounts the folder read-only and reads only its JSON.

## Scope

- Ed25519 only.
- Signers are identified by `Signature-Key` (a `jwks_uri` key, or an agent token). Looking a key up by `keyid`, as the shared test cases need,
  happens only when the caller supplies the keys; the Envoy module does not do it.
- The field policy in `policy.rs` is a library function. The Envoy module verifies, redacts and re-signs; it does not apply that policy to its upstream.
- The Envoy module handles GET responses, signed over a whole-body digest and bound to the request's method and target. Binding to the request's
  signature, per-field digests and stored keys are in the verifier library; the module does not use them yet.
- Per-field digests cover the top-level fields of a JSON object, with at most one re-signer.

The byte-for-byte vectors in `vectors/` were produced by a separate JavaScript implementation, which is not published here. All keys and seeds in
this repository are test values.
