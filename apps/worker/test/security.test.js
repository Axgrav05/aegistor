// SPDX-License-Identifier: Apache-2.0
import test from 'node:test';
import assert from 'node:assert/strict';
import { setup, envelope, SECRET, BASE } from './helpers.js';
import { signToken, verifyToken } from '../src/auth.js';
import { createKvStorage } from '../src/kv-adapter.js';
import { createMemoryStorage } from '../src/storage.js';
import { verifyWebAuthnAssertion } from '../src/webauthn.js';

const nowS = (s) => Math.floor(s.clock.t / 1000);

test('auth: missing, malformed, expired, forged, tampered, wrong secret', async () => {
  const s = setup();
  assert.equal((await s.call('GET', '/v1/state', { tok: null })).status, 401);
  assert.equal((await s.call('GET', '/v1/state', { tok: 'garbage' })).status, 401);
  const good = await s.token();
  // expiry
  const exp = await signToken({ sub: 'device-aaaa1', scope: 'rw', exp: nowS(s) - 1 }, SECRET);
  assert.equal((await s.call('GET', '/v1/devices', { tok: exp })).status, 401);
  // not short-lived
  const long = await signToken({ sub: 'device-aaaa1', scope: 'rw', exp: nowS(s) + 10 * 86400 }, SECRET);
  assert.equal((await s.call('GET', '/v1/devices', { tok: long })).status, 401);
  // wrong secret
  const forged = await signToken({ sub: 'device-aaaa1', scope: 'admin', exp: nowS(s) + 60 }, 'y'.repeat(40));
  assert.equal((await s.call('GET', '/v1/devices', { tok: forged })).status, 401);
  // tampered payload (privilege escalation) keeping old signature
  const [, sig] = (await s.token('device-aaaa1', 'ro')).split('.');
  const p = Buffer.from(JSON.stringify({ sub: 'device-aaaa1', scope: 'admin', exp: nowS(s) + 60 })).toString('base64url');
  assert.equal((await s.call('GET', '/v1/devices', { tok: `${p}.${sig}` })).status, 401);
  // alg-none style / bad scope
  const badScope = await signToken({ sub: 'device-aaaa1', scope: 'root', exp: nowS(s) + 60 }, SECRET);
  assert.equal((await s.call('GET', '/v1/devices', { tok: badScope })).status, 401);
  // valid still works; expires with clock
  assert.equal((await s.call('GET', '/v1/devices', { tok: good })).status, 200);
  s.clock.t += 601_000;
  assert.equal((await s.call('GET', '/v1/devices', { tok: good })).status, 401);
});

test('auth: missing secret fails closed with generic 500', async () => {
  const s = setup({}, { TOKEN_SECRET: 'short' });
  const r = await s.call('GET', '/v1/state', { tok: 'a.b' });
  assert.equal(r.status, 500);
  assert.ok(!JSON.stringify(await r.json()).includes('TOKEN_SECRET'));
});

test('pluggable verifyToken is honoured', async () => {
  const s = setup({ verifyToken: async () => ({ device: 'custom-dev1', scope: 'ro' }) });
  assert.equal((await s.call('GET', '/v1/history', { tok: 'anything' })).status, 200);
  assert.equal(s.events.at(-1).device, 'custom-dev1');
});

test('CORS: deny by default, allow-list, preflight', async () => {
  const s = setup();
  let r = await s.call('GET', '/v1/history', { headers: { origin: 'https://evil.example' } });
  assert.equal(r.status, 403);
  assert.equal(r.headers.get('access-control-allow-origin'), null);
  r = await s.call('GET', '/v1/history', { headers: { origin: 'https://app.example.com' } });
  assert.equal(r.status, 200);
  assert.equal(r.headers.get('access-control-allow-origin'), 'https://app.example.com');
  assert.equal(r.headers.get('vary'), 'Origin');
  r = await s.call('OPTIONS', '/v1/state', { tok: null, headers: { origin: 'https://evil.example' } });
  assert.equal(r.status, 403);
  r = await s.call('OPTIONS', '/v1/state', { tok: null, headers: { origin: 'https://app.example.com' } });
  assert.equal(r.status, 204);
  assert.match(r.headers.get('access-control-allow-headers'), /If-Match/);
  // empty / wildcard config denies everything
  for (const v of ['', '*']) {
    const d = setup({}, { ALLOWED_ORIGINS: v });
    assert.equal((await d.call('GET', '/v1/history', { headers: { origin: 'https://app.example.com' } })).status, 403);
  }
  // null origin string
  assert.equal((await s.call('GET', '/v1/history', { headers: { origin: 'null' } })).status, 403);
});

test('security headers on success and error responses', async () => {
  const s = setup();
  for (const r of [await s.call('GET', '/v1/history'), await s.call('GET', '/nope'), await s.call('POST', '/v1/state', { body: '{}' }), await s.call('GET', '/v1/state', { tok: null })]) {
    assert.match(r.headers.get('strict-transport-security'), /max-age=\d+/);
    assert.equal(r.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(r.headers.get('cache-control'), 'no-store');
    assert.equal(r.headers.get('referrer-policy'), 'no-referrer');
    assert.match(r.headers.get('content-security-policy'), /default-src 'none'/);
  }
});

test('error bodies leak nothing (no stack, paths, secrets, input echo)', async () => {
  const s = setup({ storage: () => ({ get: async () => { throw new Error('boom /Users/secret/db.sqlite TOKEN'); } }) });
  const hostile = 'device-<script>alert(1)</script>';
  const rs = [
    await s.call('GET', '/v1/state'),
    await s.call('GET', '/v1/files/' + encodeURIComponent(hostile)),
    await s.call('PUT', '/v1/state', { body: '{"x":"<img onerror=1>"}', headers: { 'if-match': '0' } }),
  ];
  for (const r of rs) {
    const t = await r.text();
    assert.ok(!/stack|at \w+ \(|\/Users|boom|TOKEN_SECRET|script|onerror|node:/i.test(t), t);
    const j = JSON.parse(t);
    assert.ok(j.error && typeof j.error.code === 'string');
  }
  assert.equal(rs[0].status, 500);
});

test('rate-limit hook returns 429 with Retry-After', async () => {
  let n = 0;
  const s = setup({ rateLimit: ({ route }) => (route === '/v1/history' && ++n > 2 ? { allowed: false, retryAfter: 30 } : { allowed: true }) });
  assert.equal((await s.call('GET', '/v1/history')).status, 200);
  assert.equal((await s.call('GET', '/v1/history')).status, 200);
  const r = await s.call('GET', '/v1/history');
  assert.equal(r.status, 429);
  assert.equal(r.headers.get('retry-after'), '30');
});

test('audit events contain metadata only', async () => {
  const s = setup();
  const secretCt = 'U0VDUkVUQ0lQSEVS';
  await s.call('PUT', '/v1/state', { body: envelope(secretCt), headers: { 'if-match': '0' } });
  await s.call('PUT', '/v1/files/' + 'Q'.repeat(20), { body: new Uint8Array(7) });
  const ev = s.events;
  assert.equal(ev.length, 2);
  for (const e of ev) {
    assert.deepEqual(Object.keys(e).sort(), ['actorKind', 'agent', 'bytes', 'device', 'method', 'op', 'route', 'status', 'ts']);
    assert.ok(!JSON.stringify(e).includes(secretCt));
    assert.ok(!JSON.stringify(e).includes('QQQQ'));
  }
  assert.equal(ev[1].route, '/v1/files/:id');
  assert.equal(ev[1].bytes, 7);
  assert.equal(ev[0].device, 'device-aaaa1');
  // an audit hook that throws never breaks requests
  const t = setup({ audit: () => { throw new Error('x'); } });
  assert.equal((await t.call('GET', '/v1/history')).status, 200);
});

test('KV adapter (against a FAKE KV binding) satisfies the storage contract', async () => {
  const m = new Map();
  const fake = {
    async getWithMetadata(k) { const e = m.get(k); return e ? { value: e.value.slice(0), metadata: e.metadata } : { value: null, metadata: null }; },
    async put(k, v, o) { const buf = typeof v === 'string' ? new TextEncoder().encode(v).buffer : v.buffer.slice(v.byteOffset, v.byteOffset + v.byteLength); m.set(k, { value: buf, metadata: o.metadata }); },
    async delete(k) { m.delete(k); },
    async list({ prefix }) { return { keys: [...m.keys()].filter((k) => k.startsWith(prefix)).map((name) => ({ name, metadata: m.get(name).metadata })), list_complete: true }; },
  };
  for (const st of [createKvStorage(fake), createMemoryStorage()]) {
    assert.deepEqual(await st.put('a', 'one', { expectedRev: null }), { ok: true, rev: 1 });
    assert.deepEqual(await st.put('a', 'two', { expectedRev: null }), { ok: false, rev: 1 });
    assert.deepEqual(await st.put('a', 'two', { expectedRev: 5 }), { ok: false, rev: 1 });
    assert.deepEqual(await st.put('a', 'two', { expectedRev: 1 }), { ok: true, rev: 2 });
    await st.put('b/x', new Uint8Array([1, 2, 3]));
    const e = await st.get('b/x');
    assert.deepEqual([...e.value], [1, 2, 3]);
    assert.equal((await st.get('a')).value, 'two');
    assert.deepEqual((await st.list('b/')).map((x) => x.key), ['b/x']);
    assert.equal(await st.delete('a'), true);
    assert.equal(await st.get('a'), null);
  }
  // full handler on the KV-backed adapter via env binding
  const s = setup({ storage: undefined });
  const r = await s.handle(new Request(BASE + '/v1/state', { headers: { authorization: `Bearer ${await s.token()}` } }), { ...s.env, AEGISTOR_KV: fake });
  assert.equal(r.status, 404);
});

test('webauthn is an explicit fail-closed stub', async () => {
  assert.deepEqual(await verifyWebAuthnAssertion({}, {}), { ok: false, reason: 'not_implemented' });
});

test('verifyToken rejects non-Bearer schemes', async () => {
  const st = createMemoryStorage();
  const tok = await signToken({ sub: 'device-aaaa1', scope: 'rw', exp: Math.floor(Date.now() / 1000) + 60 }, SECRET);
  const deps = { storage: st, now: Date.now };
  const env = { TOKEN_SECRET: SECRET };
  assert.equal(await verifyToken(new Request(BASE, { headers: { authorization: `Basic ${tok}` } }), env, deps), null);
  assert.ok(await verifyToken(new Request(BASE, { headers: { authorization: `Bearer ${tok}` } }), env, deps));
});

import { isEnvelope as _isEnv } from '../src/validate.js';
import { test as _t } from 'node:test';
import _assert from 'node:assert/strict';
_t('isEnvelope accepts optional pad 0|1 only', () => {
  const b = { v: 1, alg: 'A256GCM', iv: 'AAAAAAAAAAAAAAAA', ct: 'AAAA' };
  _assert.equal(_isEnv(b), true);
  _assert.equal(_isEnv({ ...b, pad: 1 }), true);
  _assert.equal(_isEnv({ ...b, pad: 2 }), false);
  _assert.equal(_isEnv({ ...b, extra: 1 }), false);
});
