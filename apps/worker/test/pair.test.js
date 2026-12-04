// SPDX-License-Identifier: Apache-2.0
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { setup, SECRET, BASE } from './helpers.js';
import { createFakeD1 } from './helpers-d1.js';
import { verifyToken } from '../src/auth.js';
import { hashCode } from '../src/pair.js';

const mint = async (s, body, tok) => s.call('POST', '/v1/pair', { body, tok: tok === undefined ? await s.token('device-aaaa1', 'admin', 600, 'user') : tok });
const redeem = (s, code, extra = {}) => s.call('POST', '/v1/pair/redeem', { body: { code }, tok: null, ...extra });
const verify = async (s, token) => verifyToken(new Request(BASE + '/v1/state', { headers: { authorization: `Bearer ${token}` } }), s.env, { storage: s.storage, now: () => s.clock.t });

test('pair: happy path mints a rw user token with a fresh device id, exactly once', async () => {
  const s = setup();
  const r = await mint(s);
  assert.equal(r.status, 201);
  const m = await r.json();
  assert.match(m.code, /^[A-Za-z0-9_-]{43}$/); // 256 bits
  assert.equal(m.scope, 'rw');
  assert.equal(m.role, 'user');
  assert.equal(m.ttlSeconds, 600);
  assert.equal(m.expires, Math.floor(s.clock.t / 1000) + 600);
  assert.equal(r.headers.get('cache-control'), 'no-store');

  const red = await redeem(s, m.code);
  assert.equal(red.status, 200);
  assert.equal(red.headers.get('cache-control'), 'no-store');
  const t = await red.json();
  assert.match(t.device, /^dev_[A-Za-z0-9_-]{16}$/);
  assert.equal(t.scope, 'rw');
  assert.equal(t.expires, Math.floor(s.clock.t / 1000) + 23 * 3600);
  const p = await verify(s, t.token);
  assert.deepEqual(p, { device: t.device, scope: 'rw', role: 'user' });
  // the token works against the API
  assert.equal((await s.call('GET', '/v1/history', { tok: t.token })).status, 200);
  // it cannot mint (not admin)
  assert.equal((await mint(s, undefined, t.token)).status, 403);
});

test('pair: second redeem, unknown and malformed codes share one generic response', async () => {
  const s = setup();
  const { code } = await (await mint(s)).json();
  assert.equal((await redeem(s, code)).status, 200);
  const again = await redeem(s, code);
  const unknown = await redeem(s, 'A'.repeat(43));
  const malformed = await redeem(s, 'short');
  const noBody = await s.call('POST', '/v1/pair/redeem', { tok: null });
  const badJson = await s.call('POST', '/v1/pair/redeem', { tok: null, body: '{nope' });
  const texts = [];
  for (const x of [again, unknown, malformed, noBody, badJson]) { assert.equal(x.status, 401); texts.push(await x.text()); }
  assert.equal(new Set(texts).size, 1);
  assert.match(texts[0], /invalid_code/);
  assert.ok(!texts[0].includes(code));
});

test('pair: expiry (default 10 min, boundary) and custom ttl', async () => {
  const s = setup();
  const a = await (await mint(s)).json();
  s.clock.t += 599_000;
  assert.equal((await redeem(s, a.code)).status, 200);
  const b = await (await mint(s)).json();
  s.clock.t += 600_000;
  assert.equal((await redeem(s, b.code)).status, 401);
  assert.equal(await s.storage.get(`pair/${await hashCode(b.code)}`), null, 'expired record is dropped');
  const c = await (await mint(s, { ttlSeconds: 3600 })).json();
  s.clock.t += 3599_000;
  assert.equal((await redeem(s, c.code)).status, 200);
});

test('pair: scope, role and ttl validation; admin can never be minted; non-admin cannot mint', async () => {
  const s = setup();
  for (const body of [{ scope: 'admin' }, { scope: 'root' }, { role: 'root' }, { ttlSeconds: 3601 }, { ttlSeconds: 5 }, { ttlSeconds: 1.5 }, { ttlSeconds: '600' }, { extra: 1 }, [1]]) {
    assert.equal((await mint(s, body)).status, 422, JSON.stringify(body));
  }
  assert.equal((await mint(s, '{bad')).status, 422);
  const ro = await (await mint(s, { scope: 'ro', role: 'agent' })).json();
  const t = await (await redeem(s, ro.code)).json();
  assert.deepEqual(await verify(s, t.token), { device: t.device, scope: 'ro', role: 'agent' });
  assert.equal((await s.call('PUT', '/v1/state', { tok: t.token, headers: { 'if-match': '"0"' }, body: {} })).status, 403);
  // non-admin and anonymous cannot mint
  assert.equal((await mint(s, {}, await s.token('device-aaaa1', 'rw'))).status, 403);
  assert.equal((await mint(s, {}, await s.token('device-aaaa1', 'ro'))).status, 403);
  assert.equal((await mint(s, {}, null)).status, 401);
  assert.equal((await mint(s, {}, 'garbage')).status, 401);
});

test('pair: only a SHA-256 hash is stored (inspect the store), no code or token in audit', async () => {
  const s = setup();
  const { code } = await (await mint(s)).json();
  const keys = (await s.storage.list('pair/')).map((k) => k.key);
  assert.equal(keys.length, 1);
  const h = createHash('sha256').update(code).digest('hex');
  assert.equal(keys[0], `pair/${h}`);
  const raw = (await s.storage.get(keys[0])).value;
  assert.ok(!raw.includes(code));
  assert.equal(JSON.parse(raw).h, h);
  // nothing anywhere in the store contains the code
  for (const { key } of await s.storage.list('')) {
    assert.ok(!key.includes(code));
    assert.ok(!String((await s.storage.get(key)).value).includes(code));
  }
  const red = await redeem(s, code);
  const { token } = await red.json();
  assert.equal((await s.storage.list('pair/')).length, 0, 'record removed after redeem');
  assert.ok(!JSON.stringify(s.events).includes(code));
  assert.ok(!JSON.stringify(s.events).includes(token));
  assert.ok(s.events.every((e) => e.route.startsWith('/v1/') && !e.route.includes(code)));
});

test('pair: concurrent redeems => exactly one success (memory)', async () => {
  const s = setup();
  const { code } = await (await mint(s)).json();
  const rs = await Promise.all(Array.from({ length: 25 }, () => redeem(s, code)));
  assert.equal(rs.filter((r) => r.status === 200).length, 1);
  assert.equal(rs.filter((r) => r.status === 401).length, 24);
});

test('pair: concurrent redeems => exactly one success (D1, forced interleaving)', async () => {
  const d1 = createFakeD1();
  d1.beforeRun = () => new Promise((r) => setImmediate(r));
  const s = setup({ storage: undefined }, { AEGISTOR_D1: d1 });
  const { code } = await (await mint(s)).json();
  const rs = await Promise.all(Array.from({ length: 25 }, () => redeem(s, code)));
  assert.equal(rs.filter((r) => r.status === 200).length, 1);
  assert.equal((await redeem(s, code)).status, 401);
  // D1 stored only the hash
  assert.equal((await d1.prepare('SELECT key FROM kv WHERE key LIKE ?').bind('pair/%').all()).results.length, 0);
});

test('pair: replay claim alone blocks a race even if storage delete is not atomic (KV-like)', async () => {
  const s = setup();
  const { code } = await (await mint(s)).json();
  const orig = s.storage.delete.bind(s.storage);
  s.storage.delete = async (k, o) => { await orig(k, o); return true; }; // lies: pretends it always won
  const rs = await Promise.all(Array.from({ length: 10 }, () => redeem(s, code)));
  assert.equal(rs.filter((r) => r.status === 200).length, 1);
});

test('pair: storage CAS alone blocks a race even if the replay store is bypassed', async () => {
  const claims = [];
  const s = setup({ replayCache: { checkAndStore: async (k) => { claims.push(k); return true; } } });
  const { code } = await (await mint(s)).json();
  const rs = await Promise.all(Array.from({ length: 10 }, () => redeem(s, code)));
  assert.equal(rs.filter((r) => r.status === 200).length, 1);
  assert.ok(claims.every((k) => k.startsWith('pair:') && !k.includes(code)));
});

test('pair: redeem is rate-limit aware, honours CORS, ignores bearer/signature headers', async () => {
  const seen = [];
  let allow = true;
  const s = setup({ rateLimit: (i) => { seen.push(i.route); return { allowed: allow, retryAfter: 7 }; } });
  const { code } = await (await mint(s)).json();
  allow = false;
  const lim = await redeem(s, code);
  assert.equal(lim.status, 429);
  assert.equal(lim.headers.get('retry-after'), '7');
  assert.ok(seen.includes('/v1/pair/redeem'));
  allow = true;
  // the code survived the throttled attempt; foreign origin is denied before touching it
  assert.equal((await redeem(s, code, { headers: { origin: 'https://evil.example' } })).status, 403);
  const ok = await redeem(s, code, { headers: { origin: 'https://app.example.com', authorization: 'Bearer junk', 'signature-input': 'x', signature: 'y' } });
  assert.equal(ok.status, 200);
  assert.equal(ok.headers.get('access-control-allow-origin'), 'https://app.example.com');
  const pre = await s.call('OPTIONS', '/v1/pair/redeem', { tok: null, headers: { origin: 'https://app.example.com' } });
  assert.equal(pre.status, 204);
  assert.match(pre.headers.get('allow'), /POST/);
  assert.equal((await s.call('GET', '/v1/pair/redeem', { tok: null })).status, 405);
});

test('pair: tokens use the configured kid/aud/iss and respect the lifetime cap; misconfig is a generic 500', async () => {
  const s = setup({}, { TOKEN_SECRETS: JSON.stringify({ old: 'o'.repeat(40), new: 'n'.repeat(40) }), TOKEN_SECRET: undefined, MAX_TOKEN_LIFETIME_SECONDS: '3600', TOKEN_AUD: 'a1', TOKEN_ISS: 'i1' });
  const { code } = await (await mint(s, undefined, await (await import('../src/auth.js')).signToken({ sub: 'device-aaaa1', scope: 'admin', role: 'user', exp: Math.floor(s.clock.t / 1000) + 600, kid: 'old', aud: 'a1', iss: 'i1' }, 'o'.repeat(40)))).json();
  const t = await (await redeem(s, code)).json();
  assert.equal(t.expires, Math.floor(s.clock.t / 1000) + 3600);
  const claims = JSON.parse(Buffer.from(t.token.split('.')[0], 'base64url').toString());
  assert.equal(claims.kid, 'new'); // last listed kid mints
  assert.equal(claims.aud, 'a1');
  assert.deepEqual(await verify(s, t.token), { device: t.device, scope: 'rw', role: 'user' });
  // misconfiguration at redeem time: generic 500 with no leakage; the code is NOT burned (token is minted before the claim)
  const g = setup();
  const m = await (await mint(g)).json();
  const bad = await g.handle(new Request(BASE + '/v1/pair/redeem', { method: 'POST', body: JSON.stringify({ code: m.code }) }), { ...g.env, TOKEN_SECRET: 'short' });
  assert.equal(bad.status, 500);
  assert.ok(!(await bad.text()).includes('TOKEN_SECRET'));
  assert.equal((await redeem(g, m.code)).status, 200);
});

test('pair: pending cap prunes expired codes then refuses', async () => {
  const s = setup();
  for (let i = 0; i < 100; i++) assert.equal((await mint(s)).status, 201);
  assert.equal((await mint(s)).status, 429);
  s.clock.t += 601_000;
  assert.equal((await mint(s)).status, 201);
  assert.equal((await s.storage.list('pair/')).length, 1);
});

test('pair: oversized redeem body is 413 and does not touch codes', async () => {
  const s = setup();
  const { code } = await (await mint(s)).json();
  assert.equal((await s.call('POST', '/v1/pair/redeem', { tok: null, body: 'x'.repeat(5000) })).status, 413);
  assert.equal((await redeem(s, code)).status, 200);
});

test('defaultRateLimit: only redeem, only with the binding, fails open on limiter errors', async () => {
  const { defaultRateLimit } = await import('../src/index.js');
  const calls = [];
  const lim = { limit: async (a) => { calls.push(a); return { success: calls.length <= 2 }; } };
  const env = { REDEEM_LIMITER: lim };
  const info = { ip: '1.2.3.4', route: '/v1/pair/redeem', method: 'POST' };
  assert.deepEqual(await defaultRateLimit(info, env), { allowed: true });
  assert.deepEqual(await defaultRateLimit(info, env), { allowed: true });
  assert.deepEqual(await defaultRateLimit(info, env), { allowed: false, retryAfter: 60 });
  assert.deepEqual(calls[0], { key: 'redeem:1.2.3.4' });
  assert.deepEqual(await defaultRateLimit({ ...info, route: '/v1/state' }, env), { allowed: true });
  assert.equal(calls.length, 3);
  assert.deepEqual(await defaultRateLimit(info, {}), { allowed: true });
  assert.deepEqual(await defaultRateLimit(info, { REDEEM_LIMITER: { limit: async () => { throw new Error('x'); } } }), { allowed: true });
  // wired through the handler: env is passed to the hook
  let seenEnv;
  const s = setup({ rateLimit: (i, e) => { seenEnv = e; return { allowed: true }; } });
  await s.call('GET', '/v1/history');
  assert.equal(seenEnv, s.env);
});
