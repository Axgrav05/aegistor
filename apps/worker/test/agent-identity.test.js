// SPDX-License-Identifier: Apache-2.0
import test from 'node:test';
import assert from 'node:assert/strict';
import { signRequest, createMemoryReplayCache } from '../../../packages/agent-identity/src/index.js';
import { validateEvent } from '../../../packages/anomaly-engine/src/index.js';
import { ROUTE_TEMPLATES } from '../src/index.js';
import { opForRoute, OPERATIONS, ROUTE_OPERATION } from '../../../packages/anomaly-engine/src/operations.js';
import { setup, BASE } from './helpers.js';

const AGENT = 'https://agent.example';
const kp = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
const jwk = await crypto.subtle.exportKey('jwk', kp.publicKey);
const other = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);

function mk(over = {}) {
  const anomaly = [];
  const s = setup({ resolveKey: async () => jwk, replayCache: createMemoryReplayCache(), anomaly: (e) => anomaly.push(e), ...over });
  return { ...s, anomaly };
}
async function signedCall(s, method, path, { key = kp.privateKey, tweak } = {}) {
  const url = BASE + path;
  const sigHeaders = await signRequest({ method, url, headers: {} }, {
    privateKey: key, keyid: 'k1', signatureAgent: AGENT, created: Math.floor(s.clock.t / 1000),
  });
  const headers = { ...sigHeaders, authorization: `Bearer ${await s.token()}` };
  if (tweak) tweak(headers);
  return s.handle(new Request(url, { method, headers }), s.env);
}

test('declared agent with valid signature is served and tagged declared', async () => {
  const s = mk();
  await s.call('PUT', '/v1/state', { headers: { 'if-match': '0' }, body: { v: 1, alg: 'A256GCM', iv: 'A'.repeat(16), ct: 'Y2lwaGVy' } });
  s.events.length = 0; s.anomaly.length = 0;
  const r = await signedCall(s, 'GET', '/v1/state');
  assert.equal(r.status, 200);
  const ev = s.events.at(-1);
  assert.equal(ev.actorKind, 'declared');
  assert.equal(ev.op, 'read');
  assert.equal(ev.agent.signatureAgent, AGENT);
  const an = s.anomaly.at(-1);
  assert.equal(an.actor.kind, 'agent');
  assert.match(an.actor.id, /^agent:[0-9a-f]{16}$/);
  assert.equal(validateEvent(an, s.clock.t).ok, true);
});

test('invalid signature (wrong key) is 401 even with a valid bearer token, tagged invalid-signature', async () => {
  const s = mk();
  const r = await signedCall(s, 'GET', '/v1/state', { key: other.privateKey });
  assert.equal(r.status, 401);
  assert.equal(s.events.at(-1).actorKind, 'invalid-signature');
  assert.equal(s.anomaly.at(-1).outcome, 'denied');
});

test('signature for one method/path cannot be replayed on another (401)', async () => {
  const s = mk();
  const url = BASE + '/v1/state';
  const h = await signRequest({ method: 'GET', url, headers: {} }, { privateKey: kp.privateKey, keyid: 'k1', signatureAgent: AGENT, created: Math.floor(s.clock.t / 1000) });
  const r = await s.handle(new Request(BASE + '/v1/files/abc', { method: 'DELETE', headers: { ...h, authorization: `Bearer ${await s.token()}` } }), s.env);
  assert.equal(r.status, 401);
});

test('replayed signature (same nonce) is rejected the second time', async () => {
  const s = mk();
  const url = BASE + '/v1/history';
  const h = await signRequest({ method: 'GET', url, headers: {} }, { privateKey: kp.privateKey, keyid: 'k1', signatureAgent: AGENT, created: Math.floor(s.clock.t / 1000) });
  const hdr = { ...h, authorization: `Bearer ${await s.token()}` };
  assert.equal((await s.handle(new Request(url, { headers: hdr }), s.env)).status, 200);
  assert.equal((await s.handle(new Request(url, { headers: hdr }), s.env)).status, 401);
});

test('no resolveKey configured: signed requests fail closed', async () => {
  const s = setup({});
  const r = await signedCall(s, 'GET', '/v1/state');
  assert.equal(r.status, 401);
});

test('throwing resolveKey fails closed with 401', async () => {
  const s = mk({ resolveKey: async () => { throw new Error('boom'); } });
  assert.equal((await signedCall(s, 'GET', '/v1/state')).status, 401);
});

test('valid signature alone is not authorization: missing bearer token is 401', async () => {
  const s = mk();
  const r = await signedCall(s, 'GET', '/v1/state', { tweak: (h) => { delete h.authorization; } });
  assert.equal(r.status, 401);
  assert.equal(s.events.at(-1).actorKind, 'declared');
});

test('unsigned request is undeclared (not human); user only via isUser hook', async () => {
  const s = mk();
  await s.call('GET', '/v1/history');
  assert.equal(s.events.at(-1).actorKind, 'undeclared');
  assert.equal(s.anomaly.at(-1).actor.kind, 'agent');
  assert.match(s.anomaly.at(-1).actor.id, /^dev:/);

  const u = mk({ isUser: () => true });
  await u.call('GET', '/v1/history');
  assert.equal(u.events.at(-1).actorKind, 'user');
  assert.equal(u.anomaly.at(-1).actor.kind, 'human');
  assert.equal(validateEvent(u.anomaly.at(-1), u.clock.t).ok, true);
});

test('throwing anomaly/isUser hooks never break the request', async () => {
  const s = setup({ anomaly: () => { throw new Error('x'); }, isUser: () => { throw new Error('y'); } });
  assert.equal((await s.call('GET', '/v1/history')).status, 200);
});

test('shared operation vocabulary: every worker route+method maps to a canonical op', () => {
  assert.ok(ROUTE_TEMPLATES.length >= 9);
  for (const { method, route } of ROUTE_TEMPLATES) {
    assert.ok(OPERATIONS.includes(opForRoute(method, route)), `${method} ${route}`);
  }
  assert.equal(Object.keys(ROUTE_OPERATION).length, ROUTE_TEMPLATES.length, 'no stale mapping entries');
  assert.equal(opForRoute('PATCH', '/v1/state'), null);
});

test('audit and anomaly events carry the same op name for a delete', async () => {
  const s = mk();
  await s.call('DELETE', '/v1/files/abc12345');
  assert.equal(s.events.at(-1).op, 'delete');
  assert.equal(s.anomaly.at(-1).op, 'delete');
});
