# Walkthrough

This explains the [interactive replay](https://darkedgesau.github.io/aauth-response-signer/) step by step. The replay is easier to follow; this
page is for reading alongside it, or for linking to one step.

There are two sources, and it matters which is which:

- **Getting permission** (steps 1 to 13) is [draft-hardt-oauth-aauth-protocol-11](https://www.ietf.org/archive/id/draft-hardt-oauth-aauth-protocol-11.txt).
  Section numbers below are from that revision.
- **Signing the response** (steps 14 to 17) is **not in -11**. It follows the response-signing proposal as the shared test cases in
  [stafordtituss/amep `interop-aauth-response`](https://github.com/stafordtituss/amep/tree/interop-aauth-response) exercise it, and as this repository implements it.

## The parties

| Party | Name in the replay | What it does |
|---|---|---|
| Alice | | The person the agent is acting for |
| Agent provider | `agents.example` | Vouches for the agent, and for the key it signs with |
| Person server | `person.example` | Acts for Alice: says who Alice is to each resource, and asks Alice before granting anything |
| Agent | `aauth:assistant@agents.example` | Wants to read one of Alice's orders |
| Gateway, Cache | `gateway.example`, `cache.example` | Sit between the agent and the resource |
| Resource | `orders.example` | Has the order |

## Three tokens to keep apart

Most of the flow makes sense once these are separate in your head.

| Token | `typ` | Signed by | Answers |
|---|---|---|---|
| Agent token | `aa-agent+jwt` | Agent provider | Which agent is this, and what key must it sign with? |
| Person token | `aa-person+jwt` | Person server | Which person is it acting for, as this resource knows them? |
| Auth token | `aa-auth+jwt` | Person server | What has that person allowed it to do here? |

A fourth, the resource token (`aa-resource+jwt`), is signed by the resource. It grants nothing: it is the resource saying "this is what I need",
in a form the agent can carry to the person server.

## Getting permission

| Step | What happens | -11 | Worth noticing |
|---|---|---|---|
| 1 | The agent gets an agent token | 5.1, 5.3 | `cnf.jwk` is the agent's public key. Everything later depends on it. |
| 2 | Signed `GET /orders/42` with the agent token | 11.3 | The signature covers `signature-key`, so the token cannot be swapped for another. |
| 3 | `401`, `requirement=person-token` | 6.4 | The resource knows the agent and not the person. It cannot ask for consent yet, because it does not know whose. |
| 4 | Agent asks the person server for a person token | 7.1 | The request has a body, so `content-type` and `content-digest` are signed too. |
| 5 | Person token issued | 7.1.2 | No `scope`. `aud` is this one resource, and `sub` is an id for Alice made for this resource. |
| 6 | Same `GET`, now with the person token | 7.1.3 | |
| 7 | `401`, `requirement=auth-token`, with a resource token | 6.5, 6.7 | `presented_jti` names the person token, `agent_jkt` names the agent's key, `scope` is what is being asked for. |
| 8 | Agent sends the resource token and the person token to the person server | 7.2.1 | |
| 9 | `202` with `requirement=interaction` | 7.2.2, 11.8 | Two different URLs: `Location` is for the agent to poll, `url` is for Alice to visit. |
| 10 | Alice approves | 7.3, 7.4 | This happens between Alice and the person server. The agent is not part of it. |
| 11 | Agent polls `Location` | 11.8 | Still signed, still with the agent token. |
| 12 | Auth token issued | 9.4 | Now there is a `scope`. |
| 13 | Same `GET`, now with the auth token | 9.4.2 | This request's `Signature` value is about to reappear inside the response's signature. |

In the replay these messages are recorded: they were generated once by [`gen-fixtures.mjs`](gen-fixtures.mjs) with test keys. CI checks every signature in them.

## Signing the response

These run in your browser, using this repository's Rust compiled to WebAssembly. The resource's own signature is recorded (made by Node); the cache's and
the gateway's signatures are made in the page, and all verification happens in the page.

### 14. The resource signs

The resource signs a list of lines called the *signature base*. Open "What `origin` signed" in the replay to see it. It contains:

- `@status`, `content-type` and `content-digest`: this answer, with this body.
- `@method`, `@authority`, `@path`, each marked `;req`: in answer to a request for this thing.
- `"signature";req;key="sig"`: in answer to *that particular* request. Two identical `GET`s a minute apart have different signatures, so an old answer cannot be served for the new one.

### 15. The cache re-signs

The cache verifies what it received, then adds a signature covering the resource's signature and two digests: the one it received, recorded in
`AAuth-Received-Digest`, and the one it is sending. It changed nothing, so they are equal.

### 16. The gateway redacts and re-signs

The gateway removes the card number. Now the two digests differ. This is what lets the older signatures survive the change: to check the cache's
signature, the agent rebuilds it with the digest the gateway says it received.

### 17. The agent verifies

From the outside in: the gateway's signature, then the cache's, then the resource's. The agent needs a key for each signer, and an unknown signer fails the whole chain.

## The other scenarios

| Scenario | The point | Shared test cases |
|---|---|---|
| Redaction | A verified chain says **who** changed the response. Whether they **were allowed to** is policy, checked separately by comparing the body received with the body produced. | Policy cases |
| Hiding fields | If the resource signs one salted digest per field, a proxy can drop a field it was marked as allowed to drop, and the agent needs nothing but the response to check it. | Field-digest cases |
| Attacks | Tampering, an unknown signer, a removed middle layer and a replay are all caught. **Removing the outermost layer is not**, when that layer changed nothing: an agent that requires a particular proxy on the path has to require its signature. | Chain and request-binding cases |
| Key rotation | Verifying an old response needs the old key. A key the agent stored works; a key offered later is only believed if it matches a thumbprint the agent stored. | Stored-key cases |

How this implementation does on the shared test cases is in [TEST-REPORT.md](../TEST-REPORT.md).

## Proposals

Some behaviour here is our reading of places where the current text leaves room, or a change we think it needs. Those are listed under
[Notes for the draft and the shared cases](../TEST-REPORT.md#4-notes-for-the-draft-and-the-shared-cases). Treat them as proposals, not as agreed text.

## Running it locally

```sh
node replay/build.mjs              # needs Docker, or add --native to use your own Rust
node --test replay/test.mjs        # every scenario, checked
npx serve replay/dist              # or any static file server
```
