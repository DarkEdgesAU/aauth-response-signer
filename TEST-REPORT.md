# Test report

Run on 16 December 2026 by GitHub Actions. Every push re-runs it against the latest version of the shared test cases, with each case listed on the
run's summary page: [Actions → Test](https://github.com/DarkEdgesAU/aauth-response-signer/actions/workflows/test.yml).

| | Result |
|---|---|
| Shared AAuth response-signing test cases | **All 25 cases: 31 of 31 results as expected** |
| This implementation's own tests | **45 of 45 pass** |
| Build as a proxy-wasm module for Envoy (`wasm32-wasip1`) | Builds |

## 1. Shared test cases

[stafordtituss/amep](https://github.com/stafordtituss/amep), `interop/aauth-response-signing`, branch `interop-aauth-response` at commit
[`d3a8b21`](https://github.com/stafordtituss/amep/tree/d3a8b21101f9453d77d17d2e6b354b2545dcd8b0/interop/aauth-response-signing).
Fixtures, keys and `expected.json` used unmodified. Every result is compared in full with `expected.json`. A case with both a signature finding and a
policy finding counts as two results.

Chains are listed outermost signer first. In every case the request is signed by the agent, the resource's response covers that signature, and the
request's signature is verified against the request.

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
| 10c, signatures | Declares a `/card` redaction, also changes `/total` | Verified: `gw` (redact), `res` | Yes |
| 10c, policy | The received body is given | Refuse: `change_outside_authorized_fields`, changed `/card`, `/total` | Yes |
| 10d, signatures | The same response as 10c | Verified: `gw` (redact), `res` | Yes |
| 10d, policy | No received body; independent verification required | Indeterminate: `received_body_unavailable` | Yes |
| 10e, signatures | Changes only `/card` | Verified: `gw` (redact), `res` | Yes |
| 10e, policy | The received body is given | Permit, changed `/card` | Yes |
| 11 | A valid response presented with another request to the same URL | Refused: `signature_invalid` | Yes |
| 12a, field digests | `gw-1` hides `/card` and declares it | Verified, hidden: `/card` | Yes |
| 12a, policy | `gw-1` may redact `/card` | Permit | Yes |
| 12b | `gw-1` hides `/card` and `/total`, declares only `/card` | Refused: `hidden_field_not_declared`, `/total` | Yes |
| 12c | `gw-1` changes `/total` | Refused: `field_value_mismatch`, `/total` | Yes |
| 12d | `gw-1` hides `/currency`, which may not be hidden | Refused: `field_not_hideable`, `/currency` | Yes |
| 13a | Resource key rotated out; the agent stored the JWK | Verified: `res`, key from `stored_jwk` | Yes |
| 13b | Resource key rotated out; the agent stored its thumbprint | Verified: `res`, key from `past_keys` | Yes |
| 13c | The past-keys source serves another key under the same `kid` | Refused: `stored_thumbprint_mismatch` | Yes |
| 13d | Resource key rotated out; nothing was stored | Refused: `unknown_key` | Yes |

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

### Ways round the newer features

[`tests/current_draft.rs`](tests/current_draft.rs). The first three rows and the duplicate-field row are not covered by the shared cases.

| Attempt | Result | Test |
|---|---|---|
| Copy a valid request signature onto a request for a different URL | Refused | `copying_the_request_signature_onto_another_url_is_caught` |
| Copy a valid request signature onto a `DELETE` | Refused | `copying_the_request_signature_onto_another_method_is_caught` |
| Bind to a request signature that covers the method but not the URL | Refused | `a_request_signature_that_does_not_cover_the_url_is_not_enough` |
| Answer a signed request with a response bound only to its method and URL | Refused | `a_response_that_does_not_cover_the_request_signature_is_refused` |
| Present the response to one request as the response to another for the same URL | Refused | `it_is_not_a_response_to_another_request_for_the_same_url` |
| Hide a field without declaring it | Refused | `an_undeclared_hide_is_refused` |
| Hide a field the resource did not mark hideable, and declare it | Refused | `hiding_a_fixed_field_is_refused_even_when_declared` |
| Change a value | Refused | `a_changed_value_is_refused` |
| Add a field the resource never signed | Refused | `an_added_field_is_refused` |
| Put `"total":"0.00"` before the signed `"total":"126.00"`, so two parsers read different totals | Refused | `a_field_named_twice_is_refused` |
| Hide a field the resource allows, but policy does not allow this proxy to | Refused by policy | `a_hide_is_still_subject_to_policy` |
| Supply a past key that does not match the stored thumbprint | Refused | `a_past_key_that_does_not_match_the_thumbprint_is_refused` |
| Supply past keys when no thumbprint was stored | Refused | `past_keys_without_a_stored_thumbprint_are_not_believed` |
| Use a stored key recorded for a different `kid` | Refused | `a_record_for_another_key_id_is_not_used` |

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
- **How independent this is.** The Rust was written against the draft and against our own JavaScript implementation, and extended from the shared suite's
  README, fixtures and `expected.json`. The suite's checker and generator (`check.py`, `gen.py`) were not used. The computation of a field digest is not
  in the README; it was derived from fixture 12a.
- **Reason codes are mapped.** The chain verifier reports failures as descriptive messages; the test runner maps them to the shared suite's codes
  (see `code()` in [`tests/conformance.rs`](tests/conformance.rs)). An unmapped failure is passed through and fails the comparison.
- **Signature age is not tested** by the shared cases, which carry a fixed signing time; the runner applies no maximum age.
- **In 10a and 10b the changed field is an input.** Those fixtures state which field was redacted, so they test the authorization decision and not
  whether the statement is true. 10c and 10e test that, by giving the body the proxy received.

## 4. Notes for the draft and the shared cases

Things that came up implementing this:

1. **The field digest needs specifying.** The fixtures use `SHA-256(salt bytes || JSON pointer || value as compact JSON)`. That is not written down, and
   "value as compact JSON" needs rules for escaping, numbers and key order before two implementations will agree on every value.
2. **A verifier must check the request's signature, not only that the response covers it.** Otherwise a valid request signature can be copied onto a
   request for another URL or method and the response still verifies. A case like 11, with the original signature headers and a changed URL, would test this.
3. **Field digests need a rule for duplicate keys.** With no digest over the whole body, a body naming `total` twice can show the signed value to one
   parser and a different value to another. This implementation refuses such a body.
4. **`AAuth-Hidden` with more than one re-signer is undefined.** It is one header, so a second re-signer would replace what the first one signed. This
   implementation accepts at most one re-signer for field digests.

## 5. Reproduce

Docker and Node are the only requirements.

```sh
git clone https://github.com/DarkEdgesAU/aauth-response-signer
cd aauth-response-signer
node build.mjs

git clone https://github.com/stafordtituss/amep ../amep
git -C ../amep fetch origin interop-aauth-response
git -C ../amep checkout d3a8b21101f9453d77d17d2e6b354b2545dcd8b0
node conformance.mjs ../amep/interop/aauth-response-signing
```
