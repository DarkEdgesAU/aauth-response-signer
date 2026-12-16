// The replay's scenarios. Recorded messages come from fixtures.json; every verdict, and every signature an intermediary adds, comes from
// `run`, which calls the Rust library compiled to WebAssembly. Shared by the page and by replay/test.mjs.

export const LANES = [
  { id: 'alice', name: 'Alice' },
  { id: 'provider', name: 'Agent provider' },
  { id: 'person', name: 'Person server' },
  { id: 'agent', name: 'Agent' },
  { id: 'gateway', name: 'Gateway' },
  { id: 'cache', name: 'Cache' },
  { id: 'resource', name: 'Resource' },
];

const clone = (value) => JSON.parse(JSON.stringify(value));
const without = (body, field) => { const o = JSON.parse(body); delete o[field]; return JSON.stringify(o); };
const change = (body, field, value) => JSON.stringify({ ...JSON.parse(body), [field]: value });

// The bodies a step shows, each with the digest that was signed for it, if there is one.
const sent = (title, message, body = message.body) => ({ title, body, header: 'Content-Digest', signed: message.headers['content-digest'] });
const got = (title, body, message, by) => ({ title, body, header: `AAuth-Received-Digest (${by})`, signed: message.headers['aauth-received-digest']?.match(new RegExp(`(?:^|,\\s*)${by}="([^"]+)"`))?.[1] });
const through = (name, by, received, message) => [got(`The ${name} received`, received, message, by), sent(`The ${name} sent`, message)];

export function build(fx, run) {
  const { origin: originKey, cache, gateway, rogue } = fx.signers;
  const request = fx.answered;
  const pub = ({ id, kid, x }) => ({ id, kid, x });
  // What each party is willing to believe: the keys it has for the signers before it.
  const trust = [pub(originKey), pub(cache), pub(gateway)];
  const context = (response, extra = {}) => ({ response, request, keys: trust, now: fx.now, ...extra });

  function forward(response, signer, mod, body = response.body, keys = trust) {
    const out = run({ op: 'forward', ...context(response, { keys }), layer: { ...signer, mod }, body });
    if (!out.ok) throw new Error(`${signer.label} could not forward: ${out.error}`);
    return out.response;
  }

  function verify(response, extra = {}) {
    const result = run({ op: 'verify', ...context(response, extra) });
    return { kind: 'chain', ...result };
  }

  function policy(response, received, grants) {
    return run({ op: 'assess', ...context(response), label: 'gateway', received, grants });
  }

  const grant = (kid, fields) => [{ kid, may: 'redact', fields }];
  const fromOrigin = fx.origin;
  const fromCache = forward(fromOrigin, cache, 'none');
  const redacted = without(fromCache.body, 'card');
  const fromGateway = forward(fromCache, gateway, 'redact', redacted);
  const untouchedByGateway = forward(fromCache, gateway, 'none');

  const f = fx.flow;
  const step = (from, to, title, explain, section, message, more = {}) => ({ from, to, title, explain, section, message, ...more });
  const PROTOCOL = 'draft-hardt-oauth-aauth-protocol-11';

  const responseSteps = [
    step('resource', 'cache', 'The resource signs its answer',
      'The signature covers the status, the content type and a digest of the body. It also covers the request’s method, host, path and the request’s own signature, which ties this answer to that one request.',
      'Response signing (not in -11)', fromOrigin, { bodies: [sent('The resource sent', fromOrigin)] }),
    step('cache', 'gateway', 'The cache verifies, then adds its signature',
      'The cache checks the resource’s signature first. Then it signs the resource’s signature plus the digest it received (AAuth-Received-Digest) and the digest it is sending. It changed nothing, so the two digests are equal and it declares mod=none.',
      'Response signing (not in -11)', fromCache, { bodies: through('cache', 'cache', fromOrigin.body, fromCache) }),
    step('gateway', 'agent', 'The gateway removes the card number and signs',
      'The body is now different, so its digest is different. The gateway records the digest it received, declares mod=redact and signs the cache’s signature. The resource’s and the cache’s signatures stay as they were: they still verify over the digest that was recorded as received.',
      'Response signing (not in -11)', fromGateway, { bodies: through('gateway', 'gateway', fromCache.body, fromGateway) }),
  ];

  const flowSteps = [
    step('provider', 'agent', 'The agent gets an agent token',
      'The agent provider vouches for the agent. The token names the agent (sub), its person server (ps) and the public key it must sign with (cnf.jwk).',
      `${PROTOCOL}, sections 5.1 and 5.3`, f.agentToken),
    step('agent', 'resource', 'First try: a signed request with the agent token',
      'The agent signs the method, host, path and the Signature-Key header that carries its token. Stealing the token is not enough to use it: the signature needs the private key that matches cnf.jwk.',
      `${PROTOCOL}, section 11.3`, f.callWithAgentToken),
    step('resource', 'agent', '401: who is this for?',
      'The resource knows which agent is calling but not which person it is acting for. It asks for a person token.',
      `${PROTOCOL}, section 6.4`, f.needPersonToken),
    step('agent', 'person', 'The agent asks Alice’s person server for a person token',
      'A signed POST naming the resource. Because there is a body, the signature also covers its content type and digest.',
      `${PROTOCOL}, section 7.1`, f.askPersonToken),
    step('person', 'agent', 'The person server issues a person token',
      'The token is for this resource only (aud), bound to the agent’s key (cnf.jwk), and identifies Alice by an id made for this resource (sub). It carries no scope: it says who, and nothing about what is allowed.',
      `${PROTOCOL}, section 7.1.2`, f.personToken),
    step('agent', 'resource', 'Second try: the same request with the person token',
      'Now the Signature-Key header carries the person token.',
      `${PROTOCOL}, section 7.1.3`, f.callWithPersonToken),
    step('resource', 'agent', '401: ask Alice for orders.read',
      'The resource now knows who it is dealing with, so it can say what it wants. It returns a resource token: addressed to the person server (aud), naming the person token it saw (presented_jti), the agent’s key (agent_jkt) and the scope it needs.',
      `${PROTOCOL}, sections 6.5 and 6.7`, f.needAuthToken),
    step('agent', 'person', 'The agent takes the resource token to the person server',
      'It sends both tokens: the resource token, and the person token that resource token refers to.',
      `${PROTOCOL}, section 7.2.1`, f.askAuthToken),
    step('person', 'agent', '202: Alice has to decide',
      'The person server will not grant this by itself. It returns a place to poll (Location) and an interaction URL and code to show Alice.',
      `${PROTOCOL}, sections 7.2.2 and 11.8`, f.pending),
    step('person', 'alice', 'Alice approves',
      'Alice opens the interaction URL, sees which agent is asking, for which resource and which scope, and decides. Nothing continues until Alice does.',
      `${PROTOCOL}, sections 7.3 and 7.4`, null, { consent: { agent: 'aauth:assistant@agents.example', resource: 'https://orders.example', scope: 'orders.read' } }),
    step('agent', 'person', 'The agent polls',
      'A signed GET of the Location it was given. Until Alice decides, this answers 202 again.',
      `${PROTOCOL}, section 11.8`, f.poll),
    step('person', 'agent', 'The person server issues the auth token',
      'This one carries the scope Alice approved. It is for this resource (aud), bound to the agent’s key (cnf.jwk), and short-lived.',
      `${PROTOCOL}, section 9.4`, f.authToken),
    step('agent', 'resource', 'Third try: the request with the auth token',
      'The request travels through the gateway and the cache to the resource. The resource checks the person server’s signature on the token and the agent’s signature on the request. Keep an eye on this request’s Signature header: the response will cover it.',
      `${PROTOCOL}, section 9.4.2`, f.callWithAuthToken, { via: ['gateway', 'cache'] }),
    ...responseSteps,
    step('agent', 'agent', 'The agent verifies the whole chain',
      'Starting from the outermost signature, the agent checks the gateway, then the cache, then the resource, rebuilding what each one signed. Change anything below and it is verified again as you type.',
      'Response signing (not in -11)', fromGateway, { verdict: verify(fromGateway), editable: true, bodies: [got('1. The resource sent', fromOrigin.body, fromGateway, 'cache'), got('2. The cache sent', fromCache.body, fromGateway, 'gateway'), sent('3. The gateway sent, and the agent has', fromGateway)] }),
  ];

  const check = (title, explain, response, extra = {}, more = {}) => step('agent', 'agent', title, explain, 'Response signing (not in -11)', response, { verdict: verify(response, extra), editable: true, request: extra.request ?? request, keys: extra.keys ?? trust, ...more });
  const decision = (title, explain, response, received, grants) => step('agent', 'agent', title, explain, 'Response signing (not in -11)', response, { verdict: { kind: 'policy', ...policy(response, received, grants) }, grants, handed: true, bodies: through('gateway', 'gateway', received, response) });

  const rewritten = forward(fromCache, gateway, 'redact', change(fromCache.body, 'total', '0.00'));
  const redaction = {
    id: 'redaction', title: 'Redaction',
    intro: 'A valid chain says who produced each version of the response. Whether they were allowed to make their change is a separate question, answered by policy.',
    variants: [
      { id: 'permitted', title: 'Allowed', expect: 'permit', steps: [...responseSteps, decision('Policy: the gateway may remove /card', 'The agent has the body the gateway received, checks it against the digest the gateway signed for, works out which fields changed and compares them with what the gateway is granted.', fromGateway, fromCache.body, grant('gateway-1', ['/card']))] },
      { id: 'not-granted', title: 'Valid signature, no permission', expect: 'refuse', steps: [...responseSteps, decision('Policy: the gateway may only remove /currency', 'The same response. Every signature is good, and the answer is still no.', fromGateway, fromCache.body, grant('gateway-1', ['/currency']))] },
      { id: 'rewrite', title: 'A rewrite called a redaction', expect: 'refuse', steps: [responseSteps[0], responseSteps[1],
        step('gateway', 'agent', 'The gateway changes the total and declares mod=redact', 'The gateway picks its own label for what it did, and it signs correctly. The chain will verify.', 'Response signing (not in -11)', rewritten, { bodies: through('gateway', 'gateway', fromCache.body, rewritten) }),
        check('The chain verifies', 'Nothing is wrong with the signatures. The gateway really did send this.', rewritten, {}, { bodies: through('gateway', 'gateway', fromCache.body, rewritten) }),
        decision('Policy catches it', 'Comparing the two bodies shows /total changed, whatever the gateway called it.', rewritten, fromCache.body, grant('gateway-1', ['/card'])),
      ] },
    ],
  };

  const fieldsKeys = [{ ...pub(originKey), resource: true }, pub(gateway)];
  const fieldsCheck = (body) => {
    const response = { ...clone(fx.fields), body };
    return { response, verdict: { kind: 'fields', ...run({ op: 'verify_fields', ...context(response, { keys: fieldsKeys }) }) } };
  };
  const fieldsVariant = (id, title, expect, explain, body) => {
    const { response, verdict } = fieldsCheck(body);
    return { id, title, expect, steps: [
      step('resource', 'agent', 'Signed field by field, with the card number hidden on the way',
        'Instead of one digest of the body, the resource signs one salted digest per field and marks which fields may be hidden. The gateway drops the card number and its salt, and signs AAuth-Hidden to say so.', 'Response signing (not in -11)', fx.fields, { bodies: [{ title: 'The resource signed', body: fromOrigin.body }, { title: 'The gateway sent', body: fx.fields.body }] }),
      step('agent', 'agent', title, explain, 'Response signing (not in -11)', response, { verdict, editable: 'fields', keys: fieldsKeys, bodies: [{ title: 'The resource signed', body: fromOrigin.body }, { title: 'The agent received', body }] }),
    ] };
  };
  const fields = {
    id: 'fields', title: 'Hiding fields',
    intro: 'With one digest per field, the resource’s own signature still verifies after a field is hidden. The agent does not need the original body.',
    variants: [
      fieldsVariant('declared', 'The card is hidden', 'ok', 'Every field that is present matches its signed digest, and the one that is missing was marked hideable and declared by the gateway.', fx.fields.body),
      fieldsVariant('undeclared', 'The total is dropped too', 'hidden_field_not_declared', 'The total may be hidden, but the gateway did not declare that it hid it.', without(fx.fields.body, 'total')),
      fieldsVariant('fixed', 'The order number is dropped', 'field_not_hideable', 'The resource marked the order number as a field that must always be present.', without(fx.fields.body, 'order')),
      fieldsVariant('changed', 'The total is changed', 'field_value_mismatch', 'Hiding a field is possible. Changing one is not: the value no longer matches its signed digest.', change(fx.fields.body, 'total', '0.00')),
    ],
  };

  const stripped = (() => {
    const r = clone(fromGateway);
    for (const name of ['signature-input', 'signature', 'signature-key', 'aauth-received-digest']) {
      r.headers[name] = r.headers[name].split(', ').filter((entry) => !entry.startsWith('cache=')).join(', ');
    }
    return r;
  })();
  const fromRogue = forward(fromCache, rogue, 'none');
  const tampered = { ...clone(fromGateway), body: change(fromGateway.body, 'total', '0.00') };
  const attacks = {
    id: 'attacks', title: 'Attacks',
    intro: 'Each of these starts from the same good response. See which check stops it, and one case that nothing stops.',
    variants: [
      { id: 'tampered', title: 'Body changed in transit', expect: 'the body does not match its content-digest', steps: [check('Someone changes the total after the gateway signed', 'They have no key, so they cannot sign for the new body.', tampered, {}, { bodies: [sent('The gateway sent', fromGateway), sent('The agent received', fromGateway, tampered.body)] })] },
      { id: 'rogue', title: 'Unknown signer', expect: "rogue is signed by https://rogue.example, whose key is not known", steps: [check('A proxy nobody trusts adds a layer', 'Its signature is perfectly well formed. The agent has no reason to accept its key, so the chain fails closed.', fromRogue, {}, { bodies: through('rogue proxy', 'rogue', fromCache.body, fromRogue) })] },
      { id: 'stripped', title: 'A layer is stripped', expect: 'gateway covers a signature (cache) that is not on the response', steps: [check('The cache’s signature is removed', 'The gateway signed over the cache’s signature, so the cache cannot be quietly taken out of the middle.', stripped, {}, { bodies: through('gateway', 'gateway', fromCache.body, stripped) })] },
      { id: 'replayed', title: 'Replayed to another request', expect: "origin's signature does not match what it covers", steps: [check('Yesterday’s answer, served for a new request', 'Same method, same URL, a genuine response. But the resource signed over the first request’s signature, and this request has a different one.', fromGateway, { request: fx.otherRequest }, { bodies: through('gateway', 'gateway', fromCache.body, fromGateway) })] },
      { id: 'outermost', title: 'What this does not catch', expect: 'ok', steps: [
        step('gateway', 'agent', 'A gateway that changed nothing signs', 'This time the gateway passes the body through and declares mod=none.', 'Response signing (not in -11)', untouchedByGateway, { verdict: verify(untouchedByGateway), bodies: through('gateway', 'gateway', fromCache.body, untouchedByGateway) }),
        check('The gateway’s layer is removed, and it still verifies', 'Taking off the outermost layer leaves exactly what the cache sent, which is a valid response. If an agent needs to know that a particular proxy was on the path, it has to require that proxy’s signature. The chain alone does not say.', fromCache, {}, { bodies: through('cache', 'cache', fromOrigin.body, fromCache) }),
      ] },
    ],
  };

  const old = fx.originBeforeRotation;
  const bodies = [sent('The resource sent, in November', old)];
  const rotated = (id, title, expect, explain, record) => {
    if (!record) return { id, title, expect, steps: [check(title, explain, old, {}, { bodies })] };
    const found = run({ op: 'resolve_key', kid: record.kid, record });
    if (!found.ok) return { id, title, expect, steps: [step('agent', 'agent', title, explain, 'Response signing (not in -11)', old, { verdict: { kind: 'key', ...found }, record, bodies })] };
    return { id, title, expect, steps: [check(title, explain, old, { keys: [...trust, { id: originKey.id, kid: record.kid, x: found.x }] }, { record, bodies })] };
  };
  const rotation = {
    id: 'rotation', title: 'Key rotation',
    intro: 'The resource signed this response in November and has since rotated its key. The agent wants to check it again in December.',
    variants: [
      rotated('forgotten', 'Nothing stored', 'origin is signed by https://orders.example, whose key is not known', 'The November key is no longer in the resource’s published keys, so there is nothing to verify with.'),
      rotated('stored', 'Key stored at the time', 'ok', 'The agent kept the key it fetched in November, with its RFC 7638 thumbprint. It verifies with that.', fx.rotation.stored),
      rotated('substituted', 'Someone offers a different key', 'stored_thumbprint_mismatch', 'The agent kept only the thumbprint and asks a source of past keys. The key that comes back has the right kid and is the wrong key.', fx.rotation.wrong),
    ],
  };

  return [
    { id: 'flow', title: 'The whole flow', intro: 'An agent wants to read one of Alice’s orders. Follow it from having no permission at all to verifying a response that came back through two proxies. The request side is recorded; the response side runs live.', variants: [{ id: 'happy', title: 'Happy path', expect: 'ok', steps: flowSteps }] },
    redaction, fields, attacks, rotation,
  ];
}

/** What a variant ended in, in the words its `expect` uses. */
export function outcome(variant) {
  const verdict = variant.steps.at(-1).verdict;
  if (verdict.kind === 'policy' && verdict.ok) return verdict.decision;
  return verdict.ok ? 'ok' : verdict.error;
}

/** Wraps the compiled module's exports as `run(object) -> object`. */
export function runner(exports) {
  return (input) => {
    const bytes = new TextEncoder().encode(JSON.stringify(input));
    const at = exports.alloc(bytes.length);
    new Uint8Array(exports.memory.buffer, at, bytes.length).set(bytes);
    const packed = exports.run(at, bytes.length);
    exports.dealloc(at, bytes.length);
    const out = Number(packed >> 32n), length = Number(packed & 0xffffffffn);
    const text = new TextDecoder().decode(new Uint8Array(exports.memory.buffer, out, length));
    exports.dealloc(out, length);
    return JSON.parse(text);
  };
}
