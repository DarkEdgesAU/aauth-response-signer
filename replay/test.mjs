// Runs every scenario of the replay through the compiled library and checks each ends the way the page says it does.
//   node replay/build.mjs && node --test replay/test.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createPublicKey, verify as edVerify } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { build, outcome, runner } from './site/scenarios.js';

const read = (path) => readFileSync(new URL(path, import.meta.url));
const fx = JSON.parse(read('fixtures.json'));
const { instance } = await WebAssembly.instantiate(read('dist/replay.wasm'));
const run = runner(instance.exports);
const scenarios = build(fx, run);

for (const scenario of scenarios) {
  for (const variant of scenario.variants) {
    test(`${scenario.title}: ${variant.title} -> ${variant.expect}`, () => assert.equal(outcome(variant), variant.expect));
  }
}

test('an editable step re-verifies to the same answer with what the page passes in', () => {
  for (const step of scenarios.flatMap((s) => s.variants).flatMap((v) => v.steps).filter((s) => s.editable)) {
    const op = step.editable === 'fields' ? 'verify_fields' : 'verify';
    const again = run({ op, response: step.message, request: step.request ?? fx.answered, keys: step.keys ?? Object.values(fx.signers).filter((k) => k.id !== 'https://rogue.example'), now: fx.now });
    assert.deepEqual({ ok: again.ok, error: again.error }, { ok: step.verdict.ok, error: step.verdict.error }, step.title);
  }
});

test('every response shows its bodies, and each matches the digest signed for it except where it was tampered with', () => {
  const mismatches = [];
  for (const variant of scenarios.flatMap((s) => s.variants)) {
    for (const step of variant.steps.filter((s) => s.message?.status && s.message.headers.signature)) {
      assert.ok(step.bodies?.length, `${variant.title}: ${step.title}`);
      for (const b of step.bodies.filter((b) => b.header)) {
        if (b.signed !== `sha-256=:${createHash('sha256').update(b.body).digest('base64')}:`) mismatches.push(`${variant.id}: ${b.title}`);
      }
    }
  }
  assert.deepEqual(mismatches, ['tampered: The agent received']);
});

test('a refused rewrite names the field that changed', () => {
  const variant = scenarios.find((s) => s.id === 'redaction').variants.find((v) => v.id === 'rewrite');
  assert.deepEqual(variant.steps.at(-1).verdict.changed, ['/total']);
});

test('the chain lists the resource, the cache and the gateway in order', () => {
  const { verdict } = scenarios[0].variants[0].steps.at(-1);
  assert.deepEqual(verdict.hops.map((h) => h.label), ['origin', 'cache', 'gateway']);
  assert.deepEqual(verdict.hops.map((h) => h.changed), [false, false, true]);
});

test('the signature bases the page shows are what each party signed', () => {
  const { message } = scenarios[0].variants[0].steps.at(-1);
  const who = { origin: 'resource', cache: 'cache', gateway: 'gateway' };
  for (const [label, party] of Object.entries(who)) {
    const shown = run({ op: 'base', response: message, request: fx.answered, label });
    assert.ok(shown.ok, shown.error);
    const signature = Buffer.from(message.headers.signature.match(new RegExp(`${label}=:([^:]+):`))[1], 'base64');
    assert.ok(ok(fx.public[party], shown.base, signature), label);
  }
});

// The recorded half is not verified by the page, so it is verified here.
const ok = (x, text, signature) => edVerify(null, Buffer.from(text), createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x }, format: 'jwk' }), signature);
const requests = Object.entries(fx.flow).filter(([, m]) => m.base);
for (const [name, message] of requests) {
  test(`recorded request ${name} is signed by the agent`, () => {
    assert.ok(ok(fx.public.agent, message.base, Buffer.from(message.headers.signature.match(/^sig=:(.+):$/)[1], 'base64')));
  });
}

const tokens = [...new Set(JSON.stringify(fx.flow).match(/eyJ[\w-]+\.[\w-]+\.[\w-]+/g))];
const issuers = { 'aa-agent+jwt': 'provider', 'aa-person+jwt': 'person', 'aa-resource+jwt': 'resource', 'aa-auth+jwt': 'person' };
test('there is one recorded token of each type', () => assert.equal(tokens.length, 4));
for (const token of tokens) {
  const [header, claims, signature] = token.split('.');
  const { typ } = JSON.parse(Buffer.from(header, 'base64url'));
  test(`recorded ${typ} is signed by its issuer`, () => assert.ok(ok(fx.public[issuers[typ]], `${header}.${claims}`, Buffer.from(signature, 'base64url'))));
}
