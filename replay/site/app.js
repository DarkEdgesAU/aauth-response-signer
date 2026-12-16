import { LANES, build, runner } from './scenarios.js';

const $ = (id) => document.getElementById(id);
// Everything on the page is built with this and text nodes: message content is editable, so none of it goes through innerHTML.
function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (key.startsWith('on')) node.addEventListener(key.slice(2), value);
    else if (value !== false && value != null) node.setAttribute(key, value === true ? '' : value);
  }
  node.append(...children.flat().filter((c) => c != null && c !== false));
  return node;
}

const REASONS = { 401: 'Unauthorized', 200: 'OK', 202: 'Accepted' };
let run, fx, scenarios;
const state = { scenario: 0, variant: 0, step: 0, approved: false };
const current = () => scenarios[state.scenario].variants[state.variant];

function http(message) {
  const first = message.method ? `${message.method} ${message.target} HTTP/1.1` : `HTTP/1.1 ${message.status} ${REASONS[message.status] ?? ''}`;
  const pre = el('pre', {}, first);
  for (const [name, value] of Object.entries(message.headers)) pre.append('\n', el('span', { class: 'h' }, `${name}:`), ` ${value}`);
  if (message.body) pre.append(`\n\n${message.body}`);
  return pre;
}

function tokensIn(message) {
  const found = [...new Set(JSON.stringify(message).match(/eyJ[\w-]+\.[\w-]+\.[\w-]+/g) ?? [])];
  const decode = (part) => JSON.parse(atob(part.replace(/-/g, '+').replace(/_/g, '/')));
  return found.map((token) => {
    const [header, claims] = token.split('.').slice(0, 2).map(decode);
    return el('details', { open: true }, el('summary', {}, el('code', {}, header.typ)), el('pre', {}, JSON.stringify({ header, claims }, null, 2)));
  });
}

function bases(message, request) {
  if (message.base) return [el('details', {}, el('summary', {}, 'What the agent signed'), el('pre', {}, message.base))];
  const input = message.headers?.['signature-input'];
  if (!input || !message.status) return [];
  const labels = [...input.matchAll(/(?:^|,\s*)([a-z][\w-]*)=\(/g)].map((m) => m[1]);
  return labels.map((label) => {
    const out = run({ op: 'base', response: message, request, label });
    return el('details', {}, el('summary', {}, 'What ', el('code', {}, label), ' signed'), el('pre', {}, out.ok ? out.base : out.error));
  });
}

// The bodies at a step, side by side in the order they existed, with what differs marked. A body that has a signed digest is hashed here
// and held against it.
function bodiesOf(step) {
  const bodies = step.bodies ?? [{ title: step.message.method ? 'The request body' : 'The response body', body: step.message.body }];
  if (bodies.length === 1 && !bodies[0].body) return [el('h3', {}, 'Body'), el('p', { class: 'muted none' }, 'This message has no body.')];
  const parsed = bodies.map((b) => JSON.parse(b.body));
  const names = [...new Set(parsed.flatMap(Object.keys))];
  const same = (a, b, name) => name in a && name in b && JSON.stringify(a[name]) === JSON.stringify(b[name]);
  const columns = bodies.map((b, i) => {
    const mine = parsed[i], before = parsed[i - 1], after = parsed[i + 1];
    const pre = el('pre', {}, el('span', { class: 'line' }, '{'));
    for (const name of names) {
      if (!(name in mine)) { pre.append(el('span', { class: 'line gone' }, `  (no "${name}")`)); continue; }
      const mark = before && !same(before, mine, name) ? ' sent' : after && !same(mine, after, name) ? ' received' : '';
      pre.append(el('span', { class: `line${mark}` }, `  ${JSON.stringify(name)}: ${JSON.stringify(mine[name])}`));
    }
    pre.append(el('span', { class: 'line' }, '}'));
    const column = el('div', {}, el('h4', {}, b.title), pre);
    if (b.header) {
      const check = el('p', { class: 'hash muted' }, 'Hashing…');
      column.append(check);
      crypto.subtle.digest('SHA-256', new TextEncoder().encode(b.body)).then((bytes) => {
        const actual = `sha-256=:${btoa(String.fromCharCode(...new Uint8Array(bytes)))}:`;
        check.className = actual === b.signed ? 'hash match' : 'hash mismatch';
        check.replaceChildren(el('code', {}, actual), el('br'), actual === b.signed ? `✓ same as the signed ${b.header}` : `✗ the signed ${b.header} says ${b.signed}`);
      });
    }
    return column;
  });
  const parts = [el('h3', {}, bodies.length > 1 ? 'The bodies' : 'Body'), el('div', { class: 'compare' }, columns)];
  if (step.handed) parts.push(el('p', { class: 'note muted' }, 'The response itself only carries the body on the right, and the digest of the one on the left. In this replay the agent is handed the left-hand body; in practice it has to get it from somewhere, such as the cache or an audit log.'));
  return parts;
}

function verdictBox(verdict) {
  const bad = !verdict.ok || (verdict.kind === 'policy' && verdict.decision !== 'permit');
  const box = el('div', { class: bad ? 'verdict bad' : 'verdict', 'aria-live': 'polite' });
  if (verdict.kind === 'policy' && verdict.ok) {
    box.append(el('strong', {}, verdict.decision === 'permit' ? 'Permitted' : 'Refused'));
    if (verdict.reason) box.append(el('p', {}, el('code', {}, verdict.reason)));
    if (verdict.changed) box.append(el('p', {}, 'Fields that changed: ', el('code', {}, verdict.changed.join(', ') || 'none')));
  } else if (verdict.ok) {
    box.append(el('strong', {}, 'Verified'), el('ol', {}, (verdict.hops ?? []).map((hop) =>
      el('li', {}, el('code', {}, hop.label), hop.origin ? ' is the resource’s signature' : hop.mod ? ` signed with mod=${hop.mod}${hop.changed ? ', and the body changed here' : ''}` : ' re-signed'))));
    if (verdict.hidden) box.append(el('p', {}, 'Hidden: ', el('code', {}, verdict.hidden.join(', ') || 'none')));
  } else {
    box.append(el('strong', {}, 'Refused'), el('p', {}, el('code', {}, verdict.error)));
    if (verdict.fields?.length) box.append(el('p', {}, 'Fields: ', el('code', {}, verdict.fields.join(', '))));
  }
  return box;
}

function editor(step) {
  const fields = step.editable === 'fields';
  const request = step.request ?? fx.answered;
  const keys = step.keys ?? [fx.signers.origin, fx.signers.cache, fx.signers.gateway].map(({ id, kid, x }) => ({ id, kid, x }));
  const result = el('div');
  const body = el('textarea', { spellcheck: 'false', 'aria-label': 'Response body' });
  const headers = el('textarea', { class: 'headers', spellcheck: 'false', 'aria-label': 'Response headers' });
  const load = () => {
    body.value = step.message.body;
    headers.value = Object.entries(step.message.headers).map(([k, v]) => `${k}: ${v}`).join('\n');
  };
  const check = () => {
    const parsed = Object.fromEntries(headers.value.split('\n').filter((l) => l.includes(':')).map((l) => [l.slice(0, l.indexOf(':')).trim().toLowerCase(), l.slice(l.indexOf(':') + 1).trim()]));
    const verdict = run({ op: fields ? 'verify_fields' : 'verify', response: { status: step.message.status, headers: parsed, body: body.value }, request, keys, now: fx.now });
    result.replaceChildren(verdictBox(verdict));
  };
  load();
  check();
  body.addEventListener('input', check);
  headers.addEventListener('input', check);
  return [
    result,
    el('h3', {}, 'Try to break it: edit the body or a header'),
    body,
    el('details', {}, el('summary', {}, 'Headers'), headers),
    el('div', { class: 'row' }, el('button', { onclick: () => { load(); check(); } }, 'Undo my edits')),
  ];
}

function consent(step) {
  const { agent, resource, scope } = step.consent;
  return el('div', { class: 'consent' },
    el('strong', {}, 'An agent is asking to act for you'),
    el('dl', {}, el('dt', {}, 'Agent'), el('dd', {}, agent), el('dt', {}, 'At'), el('dd', {}, resource), el('dt', {}, 'To'), el('dd', {}, scope)),
    state.approved ? el('span', { class: 'muted' }, 'You approved this, as Alice.') : el('button', { onclick: () => { state.approved = true; state.step += 1; render(); } }, 'Approve as Alice'));
}

function drawStep(step, index) {
  const lane = (id) => LANES.findIndex((l) => l.id === id);
  const at = (i) => `${((i + 0.5) / LANES.length) * 100}%`;
  const from = lane(step.from), to = lane(step.to);
  const button = el('button', {
    class: index === state.step ? 'current' : index < state.step ? 'seen' : '',
    'aria-current': index === state.step ? 'step' : false,
    disabled: blocked(index),
    onclick: () => { state.step = index; render(); },
  }, el('span', { class: 'label' }, `${index + 1}. ${step.title}`));
  if (from === to) {
    const v = step.verdict;
    const bad = v && (!v.ok || (v.kind === 'policy' && v.decision !== 'permit'));
    button.append(el('span', { class: `self${v ? (bad ? ' bad' : ' ok') : ''}`, style: `left:${at(from)}` }));
  } else {
    const [a, b] = [Math.min(from, to), Math.max(from, to)];
    button.append(el('span', { class: `arrow ${to > from ? 'right' : 'left'}`, style: `left:${at(a)};width:${((b - a) / LANES.length) * 100}%` }));
    for (const hop of step.via ?? []) button.append(el('span', { class: 'via', style: `left:${at(lane(hop))}` }));
  }
  return el('li', {}, button);
}

// In the whole flow, nothing after Alice's decision can be seen until she has made it.
function blocked(index) {
  if (state.approved) return false;
  const gate = current().steps.findIndex((s) => s.consent);
  return gate >= 0 && index > gate;
}

function render() {
  const scenario = scenarios[state.scenario], variant = current(), step = variant.steps[state.step];
  location.replace(`#${scenario.id}/${variant.id}/${state.step + 1}`);
  $('scenarios').replaceChildren(...scenarios.map((s, i) => el('button', { role: 'tab', 'aria-selected': String(i === state.scenario), onclick: () => { Object.assign(state, { scenario: i, variant: 0, step: 0 }); render(); } }, s.title)));
  $('intro').textContent = scenario.intro;
  $('variants').replaceChildren(...(scenario.variants.length < 2 ? [] : scenario.variants.map((v, i) => el('button', { 'aria-pressed': String(i === state.variant), onclick: () => { Object.assign(state, { variant: i, step: v.steps.length - 1 }); render(); } }, v.title))));
  $('lanes').replaceChildren(...LANES.map((l) => el('div', { class: l.id === step.from || l.id === step.to || step.via?.includes(l.id) ? 'on' : '' }, l.name)));
  $('steps').replaceChildren(...variant.steps.map(drawStep));
  $('position').textContent = `Step ${state.step + 1} of ${variant.steps.length}`;
  $('prev').disabled = state.step === 0;
  $('next').disabled = state.step === variant.steps.length - 1 || blocked(state.step + 1);

  const parts = [el('h2', {}, step.title), el('span', { class: 'section' }, step.section), el('p', {}, step.explain)];
  if (step.consent) parts.push(consent(step));
  if (step.record) parts.push(el('h3', {}, 'What the agent stored'), el('pre', {}, JSON.stringify(step.record, null, 2)));
  if (step.message) parts.push(...bodiesOf(step));
  if (step.grants) parts.push(el('h3', {}, 'The agent’s policy'), el('pre', {}, JSON.stringify(step.grants, null, 2)));
  if (step.editable) parts.push(...editor(step));
  else if (step.verdict) parts.push(verdictBox(step.verdict));
  if (step.message) {
    parts.push(el('h3', {}, step.message.method ? 'Request' : 'Response'), http(step.message));
    const tokens = tokensIn(step.message);
    if (tokens.length) parts.push(el('h3', {}, 'Tokens in this message, decoded'), ...tokens);
    const signed = bases(step.message, step.request ?? fx.answered);
    if (signed.length) parts.push(el('h3', {}, 'Signature bases'), ...signed);
  }
  $('detail').replaceChildren(...parts);
}

function move(by) {
  const to = state.step + by;
  if (to < 0 || to >= current().steps.length || blocked(to)) return;
  state.step = to;
  render();
}

async function start() {
  const [fixtures, wasm] = await Promise.all([fetch('fixtures.json').then((r) => r.json()), fetch('replay.wasm').then((r) => r.arrayBuffer())]);
  const { instance } = await WebAssembly.instantiate(wasm);
  fx = fixtures;
  run = runner(instance.exports);
  scenarios = build(fx, run);
  const [s, v, n] = location.hash.slice(1).split('/');
  state.scenario = Math.max(0, scenarios.findIndex((x) => x.id === s));
  state.variant = Math.max(0, scenarios[state.scenario].variants.findIndex((x) => x.id === v));
  state.step = Math.min(Math.max(0, (Number(n) || 1) - 1), current().steps.length - 1);
  while (blocked(state.step)) state.step -= 1;
  $('prev').addEventListener('click', () => move(-1));
  $('next').addEventListener('click', () => move(1));
  document.addEventListener('keydown', (e) => {
    if (e.target.closest('textarea, input')) return;
    if (e.key === 'ArrowLeft') move(-1);
    if (e.key === 'ArrowRight') move(1);
  });
  render();
}

start().catch((error) => { $('detail').replaceChildren(el('p', {}, `The replay could not load: ${error.message}`)); });
