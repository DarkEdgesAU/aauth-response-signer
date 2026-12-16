# Test report

Run on 16 December 2026, from a clean copy of this repository, in the `rust:1-slim` container (`node build.mjs` and `node conformance.mjs`).

| | Result |
|---|---|
| Shared AAuth response-signing test cases | **15 of 15 results as expected** |
| This implementation's own tests | **26 of 26 pass** |
| Build as a proxy-wasm module for Envoy (`wasm32-wasip1`) | Builds |

## 1. Shared test cases

[stafordtituss/amep](https://github.com/stafordtituss/amep), `interop/aauth-response-signing`, branch `interop-aauth-response` at commit
[`8c03ab9`](https://github.com/stafordtituss/amep/tree/8c03ab9b5227cef81de9e5f32a1b85338fc75c19/interop/aauth-response-signing).
Fixtures, keys and `expected.json` used unmodified. Every result is compared in full with `expected.json`: verified or not, the chain and its order,
each declared modification, and the reason code on failure.

Chains are listed outermost signer first.

| Case | What happens | Result | Matches |
|---|---|---|:-:|
| 01 | Passed through, headers reordered, `Via` added | Verified: `res` | Yes |
| 02 | Signed at the resource's edge | Verified: `edge` | Yes |
| 03 | One re-signer redacts | Verified: `gw` (redact), `res` | Yes |
| 04 | Re-signer forwards an upstream signature that fails | Refused: `upstream_signature_invalid` | Yes |
| 05a | Re-signer changes the status | Refused: `upstream_signature_invalid` | Yes |
| 05b | Re-signer changes the content type | Refused: `upstream_signature_invalid` | Yes |
| 06 | Recompression only | Verified: `gw` (none), `res` | Yes |
| 07 | No received digest recorded | Refused: `missing_received_digest` | Yes |
| 08a | Two re-signers cover the same upstream signature | Refused: `ambiguous_chain` | Yes |
| 08b | A signature label used twice | Refused: `duplicate_label` | Yes |
| 09 | Two hops: redact, then narrow | Verified: `gw2` (narrow), `gw1` (redact), `res` | Yes |
| 10a, signatures | Redaction of `/card` | Verified: `gw` (redact), `res` | Yes |
| 10a, policy | `gw-1` may redact `/card` | Permit | Yes |
| 10b, signatures | The same redaction of `/card` | Verified: `gw` (redact), `res` | Yes |
| 10b, policy | `gw-1` may redact only `/total` | Refuse: `redaction_not_authorized` | Yes |

## 2. Our own tests

### A change that is validly signed and still not permitted

In each row the whole chain verifies. The proxy may redact `/card`, unless the row says otherwise. The policy is given the body the proxy received,
checks it against the digest the proxy signed for, and works out which fields changed; it does not take the proxy's word for it.

Origin's body: `{"order":"42","card":"4111-1111-1111-1111","total":"126.00"}`

| What the proxy did | Decision | Test |
|---|---|---|
| Masked `/card`, or removed it | Permit | `a_permitted_redaction_is_permitted` |
| Masked `/card`, but may only redact `/total` | Refuse | `the_same_redaction_is_refused_when_only_another_field_may_be_redacted` |
| Changed `/total` to 999999 and declared `redact` | Refuse | `a_changed_value_called_a_redaction_is_refused` |
| Masked `/card` and also changed `/total` | Refuse | `a_permitted_redaction_does_not_carry_a_second_change_with_it` |
| Added `approved_for_credit: true` | Refuse | `an_added_field_is_never_a_redaction` |
| Changed `/total`, holding a grant for `/tot` | Refuse | `a_grant_for_one_name_is_not_a_grant_for_a_longer_one` |
| Masked `/card` declaring `narrow` or `none` | Refuse | `the_class_must_be_one_the_signer_may_use` |
| Masked `/card`; the grant belongs to a different proxy | Refuse | `another_signers_grant_does_not_help` |
| The "original" or delivered body supplied is not the one signed for | Refuse | `an_original_that_is_not_what_the_proxy_received_proves_nothing` |
| The origin's label is put forward as the proxy | Refuse | `the_origin_is_not_an_intermediary` |

Source: [`tests/interop.rs`](tests/interop.rs), [`src/policy.rs`](src/policy.rs)

### Keys and request binding

| Property | Test |
|---|---|
| Keys can be found by `keyid`, with the request bound by `@target-uri` | `keys_are_found_by_keyid_and_the_request_is_bound_by_its_target_uri` |
| A signed response to one request does not verify as the answer to another | `a_response_to_another_request_does_not_verify` |
| A proxy's key cannot stand in as the origin | `an_intermediary_key_cannot_stand_for_the_resource` |
| An unknown `keyid` is refused | `an_unknown_keyid_fails_closed` |
| A `keyid` cannot be used to get around a `Signature-Key` header that is present | `a_signature_key_header_is_never_bypassed_by_a_keyid` |
| No key is found by `keyid` unless the caller opted in | `nothing_is_found_by_keyid_unless_the_caller_asks_for_it` |

Source: [`tests/interop.rs`](tests/interop.rs)

### Agreement with a second implementation

Vectors produced by a separate JavaScript implementation of the same draft (that implementation is not published here; the vectors are).

| Property | Test |
|---|---|
| Signatures produced match the JavaScript ones byte for byte | `every_vector_matches_the_reference_byte_for_byte` |
| Both accept and refuse the same responses | `verification_agrees_with_the_reference_on_every_case` |
| A signer vouched for by an agent token must also be named as trusted | `a_signer_its_issuer_vouches_for_must_also_be_named` |
| Redaction removes the named fields and keeps everything else | `redaction_keeps_what_it_does_not_touch_and_agrees_with_the_shared_cases` |

Source: [`tests/vectors.rs`](tests/vectors.rs), [`vectors/`](vectors/)

### Parsing and signing

| Property | Test |
|---|---|
| Structured Fields: inner lists and parameters are read, raw text preserved | `reads_inner_lists_parameters_and_keeps_raw_text` |
| Malformed fields are refused | `refuses_what_it_cannot_read` |
| Signature members are found by label | `members_are_found_by_label_whatever_they_hold` |
| A label already in use and an unknown modification class are refused | `a_used_label_and_an_unknown_class_are_refused` |
| An expired or unreadable agent token is not signed with | `an_expired_or_unreadable_token_is_not_good_to_sign_with` |
| Signing keys must be well formed | `seeds_are_hex` |

Source: [`src/fields.rs`](src/fields.rs), [`src/sign.rs`](src/sign.rs)

## 3. How to read these results

- **This is verification of recorded responses.** The shared cases are fixtures, and they were run against the library. They were not sent through a running Envoy.
- **How independent this is.** The Rust was written against the draft and against our own JavaScript implementation. Lookup by `keyid` and support for
  `@target-uri` were added after reading the shared fixtures.
- **Reason codes are mapped.** The verifier reports failures as descriptive messages; the test runner maps them to the shared suite's codes
  (see `code()` in [`tests/conformance.rs`](tests/conformance.rs)). An unmapped failure is passed through and fails the comparison.
- **Signature age is not tested** by the shared cases, which carry a fixed signing time; the runner applies no maximum age.
- **In 10a and 10b the changed field is an input.** Those fixtures state which field was redacted, so they test the authorization decision and not
  whether the statement is true. A proxy that changed `/total` while the case said `/card` would be permitted. Detecting that needs the body the proxy
  received, which is what the tests in section 2 do. From the signed response alone, a redaction cannot be told apart from a rewrite.

## 4. Reproduce

```sh
git clone https://github.com/DarkEdgesAU/aauth-response-signer
cd aauth-response-signer
node build.mjs

git clone https://github.com/stafordtituss/amep ../amep
git -C ../amep fetch origin interop-aauth-response
git -C ../amep checkout 8c03ab9b5227cef81de9e5f32a1b85338fc75c19
node conformance.mjs ../amep/interop/aauth-response-signing
```
