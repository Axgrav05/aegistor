import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { parsePairFragment, stripFragment, buildPairLink, peekToken, redeemPairCode, createPairLink, formatCountdown, messageFor, PAIR_MESSAGES, PairError, CODE_RE } from '../src/pairing.js';
import { createApp, RECORD_KEY } from '../src/app.js';
import { createHandler } from '../../worker/src/index.js';
import { createMemoryStorage } from '../../worker/src/storage.js';
import { signToken } from '../../worker/src/auth.js';
import { memStorage, fakeTimers } from './helpers.js';

const CODE = 'A'.repeat(43);
const WORKER = 'https://worker.example';
const SECRET = 'x'.repeat(40);
const res = (status, body) => new Response(body === undefined ? null : JSON.stringify(body), { status });

test('parsePairFragment: valid, absent, malformed', () => {
  assert.deepEqual(parsePairFragment(`#pair=${CODE}`), { present: true, code: CODE });
  assert.deepEqual(parsePairFragment(`#x=1&pair=${CODE}`), { present: true, code: CODE });
  assert.deepEqual(parsePairFragment(''), { present: false });
  assert.deepEqual(parsePairFragment('#other=1'), { present: false });
  assert.deepEqual(parsePairFragment('#'), { present: false });
  assert.deepEqual(parsePairFragment(undefined), { present: false });
  for (const bad of ['#pair=', '#pair=short', `#pair=${CODE}x`, `#pair=${'A'.repeat(42)}`, `#pair=${'A'.repeat(42)}!`, `#pair=${'A'.repeat(42)}%20`, `#pair=${CODE}&pair=${CODE}z`]) {
    const r = parsePairFragment(bad);
    assert.equal(r.present, true, bad);
    if (bad.endsWith(`&pair=${CODE}z`)) continue; // first value wins in URLSearchParams.get; still a valid code
    assert.equal(r.code, null, bad);
  }
});

test('stripFragment replaces the history entry with path+query only', () => {
  const calls = [];
  stripFragment({ pathname: '/app/', search: '?a=1', hash: `#pair=${CODE}` }, { replaceState: (...a) => calls.push(a) });
  assert.deepEqual(calls, [[null, '', '/app/?a=1']]);
  assert.ok(!JSON.stringify(calls).includes(CODE));
});

test('main.js strips the fragment before any await/render and index.html stays inline-script-free', () => {
  const src = readFileSync(new URL('../src/main.js', import.meta.url), 'utf8');
  assert.match(src, /app\.forget\(\)/, 'a sign-out / forget action exists');
  const strip = src.indexOf('stripFragment(location, history)');
  assert.ok(strip > 0);
  assert.ok(strip < src.indexOf('await app.init'), 'strip precedes the first await');
  assert.ok(strip < src.indexOf('createApp('), 'strip precedes app creation');
  const html = readFileSync(new URL('../index.html', import.meta.url), 'utf8');
  assert.doesNotMatch(html, /<script(?![^>]*\bsrc=)/i);
  assert.doesNotMatch(html, /\son[a-z]+\s*=/i);
  assert.match(html, /id="status"[^>]*role="status"[^>]*aria-live="polite"/);
  assert.doesNotMatch(src, /\.innerHTML\s*=|\beval\(|document\.write\(/);
  assert.doesNotMatch(src, /\.setItem\(|sessionStorage|document\.cookie/);
});

test('buildPairLink uses the fragment and carries only the code', () => {
  const l = buildPairLink('https://host.example', CODE);
  assert.equal(l, `https://host.example/#pair=${CODE}`);
  assert.equal(new URL(l).search, '');
  assert.equal(new URL(l).pathname, '/');
  assert.equal(buildPairLink('https://host.example/x?y', CODE), `https://host.example/#pair=${CODE}`);
});

test('state messages: every error has distinct, actionable text; expired/used says how to get a new link', () => {
  for (const c of ['USED_OR_EXPIRED', 'INVALID_LINK', 'NETWORK', 'RATE_LIMITED', 'NOT_CONFIGURED', 'BAD_RESPONSE', 'NOT_ADMIN', 'TOKEN_REJECTED']) {
    assert.equal(messageFor(new PairError(c)), PAIR_MESSAGES[c]);
  }
  assert.match(PAIR_MESSAGES.USED_OR_EXPIRED, /expired or was already used/);
  assert.match(PAIR_MESSAGES.USED_OR_EXPIRED, /Add a device/);
  assert.match(PAIR_MESSAGES.paired, /does not include your encryption keys/);
  assert.match(PAIR_MESSAGES.NOT_ADMIN, /admin token/);
  assert.match(PAIR_MESSAGES.NETWORK, /not been used up|has not been used up/);
  assert.equal(messageFor(new Error('x')), PAIR_MESSAGES.BAD_RESPONSE);
  assert.equal(new Set(Object.values(PAIR_MESSAGES)).size, Object.values(PAIR_MESSAGES).length);
});

test('formatCountdown', () => {
  assert.equal(formatCountdown(1000 + 605, 1_000_000), '10:05');
  assert.equal(formatCountdown(1000 + 59, 1_000_000), '0:59');
  assert.equal(formatCountdown(1000, 1_000_000), 'Expired');
  assert.equal(formatCountdown(990, 1_000_000), 'Expired');
});

test('redeemPairCode: request shape and success', async () => {
  const seen = [];
  const fetchFn = async (url, init) => { seen.push({ url, init }); return res(200, { token: 'aaa.bbb', scope: 'rw', role: 'user', device: 'dev_x', expires: 5 }); };
  const r = await redeemPairCode({ fetchFn, workerOrigin: WORKER, code: CODE });
  assert.equal(r.token, 'aaa.bbb');
  assert.equal(seen[0].url, `${WORKER}/v1/pair/redeem`);
  assert.equal(seen[0].init.method, 'POST');
  assert.equal(seen[0].init.credentials, 'omit');
  assert.equal(seen[0].init.referrerPolicy, 'no-referrer');
  assert.equal(seen[0].init.cache, 'no-store');
  assert.deepEqual(JSON.parse(seen[0].init.body), { code: CODE });
  assert.equal(seen[0].init.headers.authorization, undefined);
  assert.ok(!seen[0].url.includes(CODE));
});

test('redeemPairCode: failures map to codes; invalid code never hits the network', async () => {
  const mk = (status, body) => async () => res(status, body);
  const code = async (fetchFn, o = {}) => redeemPairCode({ fetchFn, workerOrigin: WORKER, code: CODE, ...o }).then(() => null, (e) => e.code);
  assert.equal(await code(mk(401, { error: {} })), 'USED_OR_EXPIRED');
  assert.equal(await code(mk(410)), 'USED_OR_EXPIRED');
  assert.equal(await code(mk(429)), 'RATE_LIMITED');
  assert.equal(await code(mk(500)), 'NETWORK');
  assert.equal(await code(async () => { throw new TypeError('down'); }), 'NETWORK');
  assert.equal(await code(mk(200, { token: 'no-dot' })), 'BAD_RESPONSE');
  assert.equal(await code(mk(200, {})), 'BAD_RESPONSE');
  assert.equal(await code(async () => new Response('not json', { status: 200 })), 'BAD_RESPONSE');
  assert.equal(await code(mk(200, {}), { workerOrigin: null }), 'NOT_CONFIGURED');
  let called = 0;
  assert.equal(await code(async () => { called++; return res(200, {}); }, { code: 'short' }), 'INVALID_LINK');
  assert.equal(called, 0);
});

// ---- end to end against the REAL worker handler (in-memory storage; not real Cloudflare) ----
function world() {
  const storage = createMemoryStorage();
  const clock = { t: 1_700_000_000_000 };
  const env = { TOKEN_SECRET: SECRET };
  const handle = createHandler({ storage: () => storage, now: () => clock.t });
  const fetchFn = (url, init) => handle(new Request(url, init), env);
  const adminToken = (scope = 'admin') => signToken({ sub: 'device-aaaa1', scope, role: 'user', exp: Math.floor(clock.t / 1000) + 600 }, SECRET);
  return { storage, clock, fetchFn, adminToken };
}
async function newApp(w, { storage = memStorage(), token } = {}) {
  const timers = fakeTimers();
  const app = createApp({ storage, workerOrigin: WORKER, appOrigin: 'https://app.example', fetchFn: w.fetchFn, setTimer: timers.setTimer, clearTimer: timers.clearTimer, sleep: async () => {} });
  if (token) app.setToken(token);
  await app.init();
  return { app, storage };
}

test('e2e: admin device makes a link, new device redeems it, token is memory-only and unlocks sync only with vault keys', async () => {
  const w = world();
  const a = await newApp(w, { token: await w.adminToken() });
  const ob = await a.app.beginOnboarding();
  const key = ob.recoveryKey.take();
  await ob.confirm(key);
  await a.app.add({ date: '2026-04-01', description: 'Lunch', amountCents: 1250, category: 'other' });

  const { link, expires } = await a.app.createPairLink({ scope: 'rw', ttlSeconds: 600 });
  assert.ok(link.startsWith('https://app.example/#pair='));
  assert.equal(expires, Math.floor(w.clock.t / 1000) + 600);
  const frag = parsePairFragment(new URL(link).hash);
  assert.match(frag.code, CODE_RE);

  // New device: no token at all, redeems the fragment code.
  const b = await newApp(w);
  assert.equal(b.app.hasToken, false);
  assert.deepEqual(await b.app.redeemPairing(frag.code), { scope: 'rw' });
  assert.equal(b.app.hasToken, true);
  // token is NOT in storage in any form
  for (const v of b.storage.m.values()) assert.ok(!v.includes('.') || !/^[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}$/.test(v));
  // Pairing carries no key material: without the vault record and recovery key the device cannot read anything.
  assert.equal(b.app.status, 'no-vault');
  await b.storage.setItem(RECORD_KEY, a.storage.m.get(RECORD_KEY)); // user copies the vault record themselves
  await b.app.init();
  await assert.rejects(b.app.unlock({ recoveryKey: 'wrong' }), { code: 'UNLOCK_FAILED' });
  await b.app.unlock({ recoveryKey: key });
  assert.equal(b.app.list()[0].description, 'Lunch');
  // paired token is rw: cannot add devices
  await assert.rejects(b.app.createPairLink(), { code: 'NOT_ADMIN' });
  // lock keeps the memory-only token; forget drops it
  b.app.lock();
  assert.equal(b.app.hasToken, true);
  await b.app.unlock({ recoveryKey: key });
  b.app.forget();
  assert.equal(b.app.hasToken, false);

  // Link is single use
  const c = await newApp(w);
  await assert.rejects(c.app.redeemPairing(frag.code), { code: 'USED_OR_EXPIRED' });
  assert.equal(c.app.hasToken, false);
});

test('e2e: expired link and unknown link give USED_OR_EXPIRED', async () => {
  const w = world();
  const a = await newApp(w, { token: await w.adminToken() });
  const ob = await a.app.beginOnboarding(); await ob.confirm(ob.recoveryKey.take());
  const { link } = await a.app.createPairLink({ ttlSeconds: 60 });
  w.clock.t += 61_000;
  const b = await newApp(w);
  await assert.rejects(b.app.redeemPairing(parsePairFragment(new URL(link).hash).code), { code: 'USED_OR_EXPIRED' });
  await assert.rejects(b.app.redeemPairing('B'.repeat(43)), { code: 'USED_OR_EXPIRED' });
});

test('createPairLink: needs unlock, admin token, configured origins; server answers map to messages', async () => {
  const w = world();
  const locked = await newApp(w, { token: await w.adminToken() });
  await assert.rejects(locked.app.createPairLink(), { code: 'LOCKED' });

  // rw token: refused client-side with NO request
  let calls = 0;
  const spy = async (...a) => { calls++; return w.fetchFn(...a); };
  const rw = await w.adminToken('rw');
  await assert.rejects(createPairLink({ fetchFn: spy, workerOrigin: WORKER, appOrigin: 'https://app.example', token: rw }), { code: 'NOT_ADMIN' });
  await assert.rejects(createPairLink({ fetchFn: spy, workerOrigin: WORKER, appOrigin: 'https://app.example', token: null }), { code: 'NOT_ADMIN' });
  assert.equal(calls, 0);
  // opaque token (cannot peek) is tried; the server's 403 / 401 are mapped
  const t = (st) => createPairLink({ fetchFn: async () => res(st), workerOrigin: WORKER, appOrigin: 'https://app.example', token: 'opaque.token' }).then(() => null, (e) => e.code);
  assert.equal(await t(403), 'NOT_ADMIN');
  assert.equal(await t(401), 'TOKEN_REJECTED');
  {
    const w2 = world();
    const adm = await newApp(w2, { token: await w2.adminToken() });
    const ob2 = await adm.app.beginOnboarding(); await ob2.confirm(ob2.recoveryKey.take());
    w2.clock.t += 700_000; // token expired server-side
    await assert.rejects(adm.app.createPairLink(), { code: 'TOKEN_REJECTED' });
    assert.equal(adm.app.hasToken, false);
  }
  assert.equal(await t(429), 'RATE_LIMITED');
  assert.equal(await t(500), 'NETWORK');
  assert.equal(await createPairLink({ fetchFn: async () => res(201, { code: 'bad', expires: 1 }), workerOrigin: WORKER, appOrigin: 'https://app.example', token: 'opaque.token' }).then(() => null, (e) => e.code), 'BAD_RESPONSE');
  // request carries the bearer and only scope/ttl (no key material)
  let init;
  await createPairLink({ fetchFn: async (u, i) => { init = i; return res(201, { code: CODE, expires: 99 }); }, workerOrigin: WORKER, appOrigin: 'https://app.example', token: await w.adminToken(), scope: 'ro', ttlSeconds: 60 });
  assert.deepEqual(JSON.parse(init.body), { scope: 'ro', ttlSeconds: 60 });
  assert.match(init.headers.authorization, /^Bearer /);
  assert.equal(init.credentials, 'omit');
});

test('peekToken: reads claims for UI hints, never throws', async () => {
  const w = world();
  assert.equal(peekToken(await w.adminToken('ro')).scope, 'ro');
  for (const bad of ['', 'x', '!!!.x', null, undefined, 42]) assert.equal(peekToken(bad), null);
});
