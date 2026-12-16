// Writes replay/fixtures.json: the recorded messages of the replay, signed with made-up test keys. Uses only node:crypto, a fixed clock and
// .example hosts, and Ed25519 signatures are deterministic, so running it again gives the same file byte for byte.
//   node replay/gen-fixtures.mjs
import { createHash, createPrivateKey, createPublicKey, sign as edSign } from 'node:crypto';
import { writeFileSync } from 'node:fs';

const T = 1800000000;
const sha = (data) => createHash('sha256').update(data).digest();
const b64 = (data) => Buffer.from(data).toString('base64');
const b64url = (data) => Buffer.from(data).toString('base64url');

function key(name) {
  const seed = sha(`aauth-replay TEST key: ${name}`);
  const priv = createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]), format: 'der', type: 'pkcs8' });
  const { x } = createPublicKey(priv).export({ format: 'jwk' });
  return { seed: seed.toString('hex'), priv, x, jwk: { kty: 'OKP', crv: 'Ed25519', x } };
}
const signBytes = (k, text) => edSign(null, Buffer.from(text), k.priv);
const thumbprint = (k) => b64url(sha(JSON.stringify({ crv: 'Ed25519', kty: 'OKP', x: k.x })));
const digest = (body) => `sha-256=:${b64(sha(body))}:`;
const jwt = (k, header, claims) => {
  const input = `${b64url(JSON.stringify(header))}.${b64url(JSON.stringify(claims))}`;
  return `${input}.${b64url(signBytes(k, input))}`;
};

const keys = {
  provider: key('agent provider'),
  agent: key('agent'),
  person: key('person server'),
  resource: key('resource, December'),
  resourceOld: key('resource, November'),
  cache: key('cache'),
  gateway: key('gateway'),
  rogue: key('rogue'),
};

const AP = 'https://agents.example';
const PS = 'https://person.example';
const RS = 'https://orders.example';

const agentToken = jwt(keys.provider, { typ: 'aa-agent+jwt', alg: 'Ed25519', kid: 'ap-1' }, {
  iss: AP, dwk: 'aauth-agent.json', sub: 'aauth:assistant@agents.example', ps: PS,
  jti: 'agent-token-1', iat: T - 600, exp: T + 3600, cnf: { jwk: keys.agent.jwk },
});
const personToken = jwt(keys.person, { typ: 'aa-person+jwt', alg: 'Ed25519', kid: 'ps-1' }, {
  iss: PS, dwk: 'aauth-person.json', aud: RS, sub: 'alice-at-orders',
  jti: 'person-token-1', iat: T + 4, exp: T + 1800, cnf: { jwk: keys.agent.jwk },
});
const resourceToken = jwt(keys.resource, { typ: 'aa-resource+jwt', alg: 'Ed25519', kid: 'orders-2026-12' }, {
  iss: RS, dwk: 'aauth-resource.json', aud: PS, ps: PS, sub: 'alice-at-orders',
  presented_jti: 'person-token-1', agent_jkt: thumbprint(keys.agent), scope: 'orders.read',
  jti: 'resource-token-1', iat: T + 8, exp: T + 308,
});
const authToken = jwt(keys.person, { typ: 'aa-auth+jwt', alg: 'Ed25519', kid: 'ps-1' }, {
  iss: PS, dwk: 'aauth-person.json', aud: RS, ps: PS, sub: 'alice-at-orders', scope: 'orders.read',
  jti: 'auth-token-1', iat: T + 30, exp: T + 1800, cnf: { jwk: keys.agent.jwk },
});

function request(method, url, token, created, body) {
  const { host, pathname, search } = new URL(url);
  const headers = { host };
  const components = [['@method', method], ['@authority', host], ['@path', pathname]];
  if (body !== undefined) {
    headers['content-type'] = 'application/json';
    headers['content-digest'] = digest(body);
    components.push(['content-type', headers['content-type']], ['content-digest', headers['content-digest']]);
  }
  headers['signature-key'] = `sig=jwt;jwt="${token}"`;
  components.push(['signature-key', headers['signature-key']]);
  const params = `(${components.map(([n]) => `"${n}"`).join(' ')});created=${created}`;
  const base = [...components.map(([n, v]) => `"${n}": ${v}`), `"@signature-params": ${params}`].join('\n');
  headers['signature-input'] = `sig=${params}`;
  headers.signature = `sig=:${b64(signBytes(keys.agent, base))}:`;
  return { method, target: pathname + search, headers, ...(body !== undefined && { body }), base };
}

const json = (status, value, headers = {}) => ({ status, headers: { 'content-type': 'application/json', ...headers }, body: JSON.stringify(value) });
const ORDER = `${RS}/orders/42`;
const personTokenBody = JSON.stringify({ resource: RS });
const authTokenBody = JSON.stringify({ resource_token: resourceToken, presented_token: personToken });

const flow = {
  agentToken: json(200, { agent_token: agentToken }),
  callWithAgentToken: request('GET', ORDER, agentToken, T),
  needPersonToken: { status: 401, headers: { 'aauth-requirement': 'requirement=person-token' } },
  askPersonToken: request('POST', `${PS}/person-token`, agentToken, T + 3, personTokenBody),
  personToken: json(200, { person_token: personToken, expires_in: 1796 }),
  callWithPersonToken: request('GET', ORDER, personToken, T + 7),
  needAuthToken: { status: 401, headers: { 'aauth-requirement': `requirement=auth-token; resource-token="${resourceToken}"` } },
  askAuthToken: request('POST', `${PS}/token`, agentToken, T + 10, authTokenBody),
  pending: json(202, { status: 'pending' }, {
    location: `${PS}/pending/abc123`, 'retry-after': '5', 'cache-control': 'no-store',
    'aauth-requirement': `requirement=interaction; url="${PS}/interaction"; code="A1B2-C3D4"`,
  }),
  poll: request('GET', `${PS}/pending/abc123`, agentToken, T + 28),
  authToken: json(200, { auth_token: authToken, expires_in: 1770 }, { 'cache-control': 'no-store' }),
  callWithAuthToken: request('GET', ORDER, authToken, T + 32),
};

// What the resource answers, signed over the body's digest and bound to the request it answers.
const order = { order: '42', total: '126.00', currency: 'AUD', card: '4111 1111 1111 1111' };
const body = JSON.stringify(order);
const answered = flow.callWithAuthToken;
const requestSignature = answered.headers.signature.slice('sig='.length);
const bound = [
  ['"@method";req', 'GET'], ['"@authority";req', 'orders.example'], ['"@path";req', '/orders/42'], ['"signature";req;key="sig"', requestSignature],
];

function originResponse(k, kid) {
  const headers = { 'content-type': 'application/json', 'content-digest': digest(body) };
  const components = [['"@status"', '200'], ['"content-type"', headers['content-type']], ['"content-digest"', headers['content-digest']], ...bound];
  const params = `(${components.map(([n]) => n).join(' ')});created=${T + 33};keyid="${kid}"`;
  const base = [...components.map(([n, v]) => `${n}: ${v}`), `"@signature-params": ${params}`].join('\n');
  headers['signature-input'] = `origin=${params}`;
  headers.signature = `origin=:${b64(signBytes(k, base))}:`;
  headers['signature-key'] = `origin=jwks_uri;id="${RS}";kid="${kid}"`;
  return { status: 200, headers, body };
}

// The same answer signed with one salted digest per field, then re-signed by a gateway that hid the card number.
function fieldsResponse() {
  const hideable = { order: false, total: true, currency: true, card: true };
  const salt = (name) => sha(`aauth-replay TEST salt: ${name}`).subarray(0, 16);
  const digests = {}, salts = {};
  for (const [name, value] of Object.entries(order)) {
    digests[`/${name}`] = { digest: b64(sha(Buffer.concat([salt(name), Buffer.from(`/${name}${JSON.stringify(value)}`)]))), hideable: hideable[name] };
    if (name !== 'card') salts[`/${name}`] = b64(salt(name));
  }
  const headers = {
    'content-type': 'application/json',
    'aauth-field-digests': b64(JSON.stringify(digests)),
    'aauth-field-salts': b64(JSON.stringify(salts)),
    'aauth-hidden': b64(JSON.stringify(['/card'])),
  };
  const origin = [['"@status"', '200'], ['"content-type"', 'application/json'], ['"aauth-field-digests"', headers['aauth-field-digests']], ...bound];
  const originParams = `(${origin.map(([n]) => n).join(' ')});created=${T + 33};keyid="orders-2026-12"`;
  const originSig = `:${b64(signBytes(keys.resource, [...origin.map(([n, v]) => `${n}: ${v}`), `"@signature-params": ${originParams}`].join('\n')))}:`;
  const gw = [['"signature";key="origin"', originSig], ['"aauth-hidden"', headers['aauth-hidden']], ['"content-type"', 'application/json'], ['"@status"', '200']];
  const gwParams = `(${gw.map(([n]) => n).join(' ')});created=${T + 35};keyid="gateway-1"`;
  const gwSig = `:${b64(signBytes(keys.gateway, [...gw.map(([n, v]) => `${n}: ${v}`), `"@signature-params": ${gwParams}`].join('\n')))}:`;
  headers['signature-input'] = `origin=${originParams}, gateway=${gwParams}`;
  headers.signature = `origin=${originSig}, gateway=${gwSig}`;
  const { card, ...shown } = order;
  return { status: 200, headers, body: JSON.stringify(shown) };
}

const signer = (k, label, id, kid, created) => ({ label, id, kid, seed: k.seed, x: k.x, created });
const fixtures = {
  note: 'Generated by replay/gen-fixtures.mjs. Every key, seed, token and name here is a made-up test value.',
  now: T + 60,
  public: Object.fromEntries(Object.entries(keys).map(([name, k]) => [name, k.x])),
  flow,
  answered: { method: 'GET', authority: 'orders.example', path: '/orders/42', signature: answered.headers.signature },
  otherRequest: (() => { const r = request('GET', ORDER, authToken, T + 90); return { method: 'GET', authority: 'orders.example', path: '/orders/42', signature: r.headers.signature }; })(),
  origin: originResponse(keys.resource, 'orders-2026-12'),
  originBeforeRotation: originResponse(keys.resourceOld, 'orders-2026-11'),
  fields: fieldsResponse(),
  signers: {
    origin: { id: RS, kid: 'orders-2026-12', x: keys.resource.x },
    cache: signer(keys.cache, 'cache', 'https://cache.example', 'cache-1', T + 34),
    gateway: signer(keys.gateway, 'gateway', 'https://gateway.example', 'gateway-1', T + 35),
    rogue: signer(keys.rogue, 'rogue', 'https://rogue.example', 'rogue-1', T + 36),
  },
  rotation: {
    stored: { kid: 'orders-2026-11', jwk: { ...keys.resourceOld.jwk, kid: 'orders-2026-11', roles: ['resource'] }, jkt: thumbprint(keys.resourceOld) },
    wrong: { kid: 'orders-2026-11', jkt: thumbprint(keys.resourceOld), past_keys: [{ ...keys.rogue.jwk, kid: 'orders-2026-11', roles: ['resource'] }] },
  },
};

writeFileSync(new URL('fixtures.json', import.meta.url), `${JSON.stringify(fixtures, null, 2)}\n`);
console.log('wrote replay/fixtures.json');
