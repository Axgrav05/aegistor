// SPDX-License-Identifier: Apache-2.0
// Sealed inbox routes against the real handler. SYNTHETIC: real agents/browsers are not exercised.
import test from 'node:test';
import assert from 'node:assert/strict';
import { signRequest } from '../../../packages/agent-identity/src/index.js';
import { generateInboxKeyPair, sealProposal, openProposal } from '../../../packages/inbox/src/index.js';
import { setup, BASE } from './helpers.js';

const AGENT = 'https://agent.example';
const kp = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
const jwk = await crypto.subtle.exportKey('jwk', kp.publicKey);
const T0 = 1_700_000_000;
const keysEnv = () => ({ AGENT_KEYS: JSON.stringify({ [AGENT]: [{ keyid: 'k1', publicKey: jwk, expires: T0 + 3600 }] }) });
const thumb = Buffer.from(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(JSON.stringify({ crv: 'Ed25519', kty: 'OKP', x: jwk.x })))).toString('base64url');
const inbox = await generateInboxKeyPair();
const resolveAgent = (k) => (k === thumb ? { publicKey: { kty: 'OKP', crv: 'Ed25519', x: jwk.x } } : null);
let n = 0;
const sealed = (over = {}) => sealProposal({ recipientPublicJwk: inbox.publicJwk, proposal: { id: `prop-${String(++n).padStart(8, '0')}`, tool: 'add_expense', args: { amount_cents: 500, merchant: 'Cafe' }, ...over }, agent: { privateKey: kp.privateKey, keyid: thumb }, now: T0 * 1000 });

async function agentPost(s, body, { tok, sign = true } = {}) {
  const base = sign ? await signRequest({ method: 'POST', url: BASE + '/v1/inbox', headers: {} }, { privateKey: kp.privateKey, keyid: 'k1', signatureAgent: AGENT, created: T0, body }) : {};
  return s.handle(new Request(BASE + '/v1/inbox', { method: 'POST', headers: { ...base, authorization: `Bearer ${tok ?? await s.token('device-agent1', 'ro', 600, 'agent')}` }, body }), s.env);
}
const human = async (s, method, path) => s.handle(new Request(BASE + path, { method, headers: { authorization: `Bearer ${await s.token('device-human1', 'rw', 600, 'user')}` } }), s.env);

test('a signed agent can post a sealed proposal; the human lists it, opens it, and acknowledges it', async () => {
  const s = setup({}, keysEnv());
  const r = await agentPost(s, await sealed());
  assert.equal(r.status, 201);
  const { id } = await r.json();
  assert.match(id, /^[0-9a-f]{16}-\d{13}-[0-9a-f]{8}$/);

  const list = await human(s, 'GET', '/v1/inbox');
  assert.equal(list.status, 200);
  const { items } = await list.json();
  assert.equal(items.length, 1);
  const opened = await openProposal({ privateJwk: inbox.privateJwk, sealed: items[0].sealed, resolveAgent, now: T0 * 1000 });
  assert.equal(opened.ok, true);
  assert.equal(opened.proposal.tool, 'add_expense');

  assert.equal((await human(s, 'DELETE', `/v1/inbox/${id}`)).status, 204);
  assert.equal((await human(s, 'DELETE', `/v1/inbox/${id}`)).status, 404);
  assert.deepEqual((await (await human(s, 'GET', '/v1/inbox')).json()).items, []);
});

test('the server stores ciphertext only: nothing in storage mentions the expense', async () => {
  const s = setup({}, keysEnv());
  await agentPost(s, await sealed({ args: { amount_cents: 777, merchant: 'SecretShop' } }));
  const keys = await s.storage.list('inbox/');
  assert.equal(keys.length, 1);
  const e = await s.storage.get(keys[0].key);
  assert.ok(!String(e.value).includes('SecretShop') && !String(e.value).includes('777'));
});

test('unsigned requests, invalid signatures and humans cannot post', async () => {
  const s = setup({}, keysEnv());
  const body = await sealed();
  assert.equal((await agentPost(s, body, { sign: false })).status, 403, 'bearer without a signature is not a declared agent');
  const hp = await s.handle(new Request(BASE + '/v1/inbox', { method: 'POST', headers: { authorization: `Bearer ${await s.token('device-human1', 'rw', 600, 'user')}` }, body }), s.env);
  assert.equal(hp.status, 403);
  // signature over a different body
  const sig = await signRequest({ method: 'POST', url: BASE + '/v1/inbox', headers: {} }, { privateKey: kp.privateKey, keyid: 'k1', signatureAgent: AGENT, created: T0, body: 'other' });
  const bad = await s.handle(new Request(BASE + '/v1/inbox', { method: 'POST', headers: { ...sig, authorization: `Bearer ${await s.token('device-agent1', 'ro', 600, 'agent')}` }, body }), s.env);
  assert.equal(bad.status, 401);
  assert.equal((await s.storage.list('inbox/')).length, 0);
});

test('an agent cannot list or delete the inbox, and a ro token cannot reach it as a human', async () => {
  const s = setup({}, keysEnv());
  const r = await agentPost(s, await sealed());
  const { id } = await r.json();
  const tok = await s.token('device-agent1', 'rw', 600, 'agent');
  for (const [m, p] of [['GET', '/v1/inbox'], ['DELETE', `/v1/inbox/${id}`]]) {
    const x = await s.handle(new Request(BASE + p, { method: m, headers: { authorization: `Bearer ${tok}` } }), s.env);
    assert.equal(x.status, 403, `${m} ${p}`);
  }
  const ro = await s.handle(new Request(BASE + '/v1/inbox', { method: 'GET', headers: { authorization: `Bearer ${await s.token('device-human1', 'ro', 600, 'user')}` } }), s.env);
  assert.equal(ro.status, 403);
  assert.equal((await s.storage.list('inbox/')).length, 1);
});

test('malformed or oversized bodies are refused and never stored', async () => {
  const s = setup({}, keysEnv());
  for (const body of ['not json', '{}', JSON.stringify({ v: 1, rcpt: 'x', epk: 'a.b', iv: 'a', ct: 'b' }), 'x'.repeat(20000)]) {
    const r = await agentPost(s, body);
    assert.ok([401, 413, 422].includes(r.status), String(r.status)); // oversized signed bodies fail closed as 401 and must not hang
  }
  assert.equal((await s.storage.list('inbox/')).length, 0);
});

test('quotas: per agent and in total', async () => {
  const s = setup({}, { ...keysEnv(), MAX_INBOX_PER_AGENT: '2', MAX_INBOX_TOTAL: '5' });
  assert.equal((await agentPost(s, await sealed())).status, 201);
  assert.equal((await agentPost(s, await sealed())).status, 201);
  assert.equal((await agentPost(s, await sealed())).status, 429);
  const s2 = setup({}, { ...keysEnv(), MAX_INBOX_TOTAL: '1' });
  assert.equal((await agentPost(s2, await sealed())).status, 201);
  assert.equal((await agentPost(s2, await sealed())).status, 429);
});

test('ack id is strictly validated (no traversal into other records)', async () => {
  const s = setup({}, keysEnv());
  await s.storage.put('state', '{}');
  for (const bad of ['..', 'state', '%2e%2e', 'a'.repeat(40)]) {
    const r = await human(s, 'DELETE', `/v1/inbox/${bad}`);
    assert.ok([400, 404].includes(r.status), bad);
  }
  assert.ok(await s.storage.get('state'));
});

test('audit and anomaly vocabulary: inbox routes are known operations', async () => {
  const events = [];
  const s = setup({ anomaly: (e) => events.push(e) }, keysEnv());
  await agentPost(s, await sealed());
  assert.equal(events.at(-1).op, 'write');
  assert.equal(events.at(-1).actor.kind, 'agent');
});
