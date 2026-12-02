// SPDX-License-Identifier: Apache-2.0
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  signRequest, verifyAgentRequest, classifyRequest, createMemoryReplayCache,
} from '../src/index.js';
import { normalizeHeaders } from '../src/base.js';

const NOW = 1_700_000_000;
const AGENT = 'https://agent.example';
const kp = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
const jwk = await crypto.subtle.exportKey('jwk', kp.publicKey);
const opts = (over = {}) => ({
  now: NOW * 1000, maxSkewSeconds: 30, replayCache: createMemoryReplayCache(),
  resolveKey: async () => jwk, ...over,
});
async function signed(over = {}, req = {}) {
  const request = { method: 'GET', url: 'https://shop.example/v1/state', headers: {}, ...req };
  const headers = await signRequest(request, {
    privateKey: kp.privateKey, keyid: 'k1', signatureAgent: AGENT, created: NOW, ...over,
  });
  return { ...request, headers };
}
const reason = async (r, o) => (await verifyAgentRequest(r, o ?? opts())).reason;

test('#1 signature over GET /v1/state cannot be replayed as DELETE on another path', async () => {
  const r = await signed();
  assert.equal((await verifyAgentRequest(r, opts())).ok, true);
  assert.equal(await reason({ ...r, method: 'DELETE', url: 'https://shop.example/v1/files/x?a=1' }), 'bad-signature');
  // old weak component set is no longer accepted by default
  const weak = await signed({ components: ['@authority', 'signature-agent'] });
  assert.equal(await reason(weak), 'missing-component');
});

test('#1 requireContentDigest enforces and verifies the body', async () => {
  const body = '{"a":1}';
  const r = { ...(await signed({ body }, { method: 'POST' })), body };
  const o = () => opts({ requireContentDigest: true });
  assert.equal((await verifyAgentRequest(r, o())).ok, true);
  assert.equal(await reason({ ...r, body: '{"a":2}' }, o()), 'content-digest-mismatch');
  assert.equal(await reason({ ...r, body: new TextEncoder().encode(body) }, o()), undefined);
  // signed without digest coverage
  const nod = { ...(await signed({}, { method: 'POST' })), body };
  assert.equal(await reason(nod, o()), 'missing-content-digest');
  // digest covered but wrong header value: tamper header -> signature fails
  const t = { ...r, headers: { ...r.headers, 'content-digest': 'sha-256=:AAAA:' } };
  assert.equal(await reason(t, o()), 'bad-signature');
  // without the option and without coverage a body is not checked
  assert.equal((await verifyAgentRequest(nod, opts())).ok, true);
});

test('#2 replay at exactly expires+skew is rejected the second time', async () => {
  const c = createMemoryReplayCache();
  const o = () => opts({ replayCache: c, now: (NOW + 100 + 30) * 1000 });
  const r = await signed({ created: NOW, expires: NOW + 100, nonce: 'edge' });
  assert.equal((await verifyAgentRequest(r, o())).ok, true);
  assert.equal(await reason(r, o()), 'replay');
});

test('#3 signature-agent hygiene runs before resolveKey and normalizes origin', async () => {
  let called = 0;
  const o = () => opts({ resolveKey: async () => { called++; return jwk; } });
  const bads = ['https://127.0.0.1', 'https://[::1]', 'https://agent.example:8443', 'https://agent.example:443',
    'https://localhost', 'https://x.localhost', 'https://printer.local', 'https://db.internal', 'https://intranet',
    'https://u@agent.example', 'https://agent.example#f', 'https://2130706433', 'https://agent.example.'];
  for (const sa of bads) {
    assert.equal(await reason(await signed({ signatureAgent: sa }), o()), 'invalid-signature-agent', sa);
  }
  assert.equal(called, 0);
  const seen = [];
  const r = await signed({ signatureAgent: 'https://Agent.Example/dir' });
  const res = await verifyAgentRequest(r, opts({ resolveKey: async (sa) => { seen.push(sa); return jwk; } }));
  assert.equal(res.ok, true);
  assert.equal(res.agent.signatureAgent, 'https://agent.example');
  assert.deepEqual(seen, ['https://agent.example']);
});

test('#3 preAuthRateLimit hook runs before resolveKey', async () => {
  let called = 0; let src;
  const o = opts({ preAuthRateLimit: ({ source }) => { src = source; return false; }, resolveKey: async () => { called++; return jwk; } });
  assert.equal(await reason({ ...(await signed()), source: '1.2.3.4' }, o), 'rate-limited');
  assert.equal(called, 0); assert.equal(src, '1.2.3.4');
});

test('#4 per-agent and per-key quotas, lifetime cap, heap expiry', async () => {
  const c = createMemoryReplayCache({ maxPerAgent: 2, maxPerKey: 5 });
  const sc = { signatureAgent: 'a', keyid: 'k' };
  assert.equal(c.checkAndStore('1', NOW + 10, NOW, sc), true);
  assert.equal(c.checkAndStore('2', NOW + 20, NOW, sc), true);
  assert.throws(() => c.checkAndStore('3', NOW + 20, NOW, sc), { code: 'replay-quota-agent' });
  assert.equal(c.checkAndStore('3', NOW + 20, NOW + 11, sc), true); // '1' reclaimed
  assert.equal(c.checkAndStore('x', NOW + 20, NOW, { signatureAgent: 'b', keyid: 'k' }), true); // other agent unaffected
  const k = createMemoryReplayCache({ maxPerKey: 1 });
  k.checkAndStore('1', NOW + 10, NOW, sc);
  assert.throws(() => k.checkAndStore('2', NOW + 10, NOW, sc), { code: 'replay-quota-key' });
  // quota surfaces as a verify reason
  const o = opts({ replayCache: createMemoryReplayCache({ maxPerKey: 1 }) });
  assert.equal((await verifyAgentRequest(await signed({ nonce: 'q1' }), o)).ok, true);
  assert.equal(await reason(await signed({ nonce: 'q2' }), o), 'replay-quota-key');
  // default max lifetime 300
  assert.equal(await reason(await signed({ expires: NOW + 301 })), 'bad-lifetime');
  assert.equal((await verifyAgentRequest(await signed({ expires: NOW + 301 }), opts({ maxLifetimeSeconds: 600 }))).ok, true);
});

test('#5 arrays of [name,value] pairs are converted, not silently undeclared', async () => {
  const r = await signed();
  const pairs = Object.entries(r.headers);
  assert.equal((await verifyAgentRequest({ ...r, headers: pairs }, opts())).ok, true);
  assert.equal(await classifyRequest({ ...r, headers: pairs }, opts({ replayCache: createMemoryReplayCache() })), 'declared');
  assert.throws(() => normalizeHeaders(['a', 'b']), TypeError);
  assert.throws(() => normalizeHeaders([['a']]), TypeError);
});
