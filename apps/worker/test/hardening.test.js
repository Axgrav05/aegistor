// SPDX-License-Identifier: Apache-2.0
import test from 'node:test';
import assert from 'node:assert/strict';
import { setup, envelope, SECRET, BASE } from './helpers.js';
import { createFakeD1 } from './helpers-d1.js';
import { createD1Storage } from '../src/d1-adapter.js';
import { createKvStorage } from '../src/kv-adapter.js';
import { createMemoryStorage, deviceOps } from '../src/storage.js';
import { signToken, verifyToken } from '../src/auth.js';
import { createHandler } from '../src/index.js';

const nowS = (s) => Math.floor(s.clock.t / 1000);
const fid = (c) => c.repeat(20);

test('#6 D1 adapter satisfies the storage contract incl. CAS and binary values', async () => {
  const st = createD1Storage(createFakeD1());
  assert.equal(st.concurrencySafe, true);
  assert.deepEqual(await st.put('a', 'one', { expectedRev: null }), { ok: true, rev: 1 });
  assert.deepEqual(await st.put('a', 'two', { expectedRev: null }), { ok: false, rev: 1 });
  assert.deepEqual(await st.put('a', 'two', { expectedRev: 5 }), { ok: false, rev: 1 });
  assert.deepEqual(await st.put('a', 'two', { expectedRev: 1 }), { ok: true, rev: 2 });
  assert.deepEqual(await st.put('nokey', 'x', { expectedRev: 1 }), { ok: false, rev: null });
  assert.deepEqual(await st.put('a', 'three'), { ok: true, rev: 3 });
  await st.put('b/x', new Uint8Array([1, 2, 3]));
  assert.deepEqual([...(await st.get('b/x')).value], [1, 2, 3]);
  assert.equal((await st.get('a')).value, 'three');
  assert.deepEqual((await st.list('b/')).map((x) => x.key), ['b/x']);
  assert.equal(await st.delete('a', { expectedRev: 99 }), false);
  assert.equal(await st.delete('a', { expectedRev: 3 }), true);
  assert.equal(await st.get('a'), null);
});

test('#6 concurrent PUTs with the same If-Match: exactly one wins on D1', async () => {
  const d1 = createFakeD1();
  // Force every handler to read the same revision before any write lands.
  const s = setup({ storage: () => createD1Storage(d1) });
  d1.beforeRun = async (q) => { if (/^UPDATE|^INSERT INTO kv \(key, value, t, rev, size\) VALUES \(\?, \?, \?, 1, \?\) ON CONFLICT\(key\) DO NOTHING/.test(q)) await new Promise((r) => setTimeout(r, 5)); };
  const rs = await Promise.all([1, 2, 3].map((i) => s.call('PUT', '/v1/state', { body: envelope(`Y2lwaGVy${i}`), headers: { 'if-match': '0' } })));
  assert.deepEqual(rs.map((r) => r.status).sort(), [200, 409, 409]);
});

test('#6 createHandler accepts a raw D1 binding and a raw KV binding via env', async () => {
  const s = setup({ storage: undefined });
  const env = { ...s.env, AEGISTOR_D1: createFakeD1() };
  const tok = await s.token();
  const put = await s.handle(new Request(BASE + '/v1/state', { method: 'PUT', headers: { authorization: `Bearer ${tok}`, 'if-match': '0' }, body: JSON.stringify(envelope()) }), env);
  assert.equal(put.status, 200);
  const h = await s.handle(new Request(BASE + '/v1/history', { headers: { authorization: `Bearer ${tok}` } }), env);
  assert.equal((await h.json()).revisions.length, 1);
  const s2 = setup({ storage: () => createFakeD1() });
  assert.equal((await s2.call('GET', '/v1/history')).status, 200);
});

test('#6 KV adapter is marked not concurrency-safe', () => {
  assert.equal(createKvStorage({}).concurrencySafe, false);
  assert.equal(createMemoryStorage().concurrencySafe, true);
});

test('#6 failed history write fails the request (retried first)', async () => {
  const base = createMemoryStorage();
  let histCalls = 0;
  const flaky = (failures) => ({ ...base, put: async (k, v, o) => { if (k.startsWith('hist/') && ++histCalls <= failures) return { ok: false, rev: 1 }; return base.put(k, v, o); } });
  let s = setup({ storage: () => flaky(2) });
  assert.equal((await s.call('PUT', '/v1/state', { body: envelope(), headers: { 'if-match': '0' } })).status, 200); // retried
  histCalls = 0;
  const base2 = createMemoryStorage();
  s = setup({ storage: () => ({ ...base2, put: async (k, v, o) => { if (k.startsWith('hist/')) throw new Error('down'); return base2.put(k, v, o); } }) });
  const r = await s.call('PUT', '/v1/state', { body: envelope(), headers: { 'if-match': '0' } });
  assert.equal(r.status, 503);
  assert.equal((await r.json()).error.code, 'history_write_failed');
});

for (const [name, mk] of [['memory', () => createMemoryStorage()], ['d1', () => createD1Storage(createFakeD1())]]) {
  test(`#7 revoked device cannot be resurrected by putDevice (${name})`, async () => {
    const st = mk();
    const s = setup({ storage: () => st });
    const rec = { label: 'phone', wrapped: 'QUJD' };
    assert.equal((await s.call('PUT', '/v1/devices/device-zzzz1', { body: rec })).status, 200);
    assert.equal((await s.call('DELETE', '/v1/devices/device-zzzz1')).status, 200);
    assert.equal((await s.call('PUT', '/v1/devices/device-zzzz1', { body: rec })).status, 409);
    assert.equal(await st.get('dev/device-zzzz1'), null);
    // interleaved: put and revoke racing, the device record must not survive
    const id = 'device-race1';
    await Promise.all([st.putDevice(id, '{}'), st.revokeDevice(id, 1), st.putDevice(id, '{}')]);
    await st.revokeDevice(id, 2);
    assert.equal(await st.get(`dev/${id}`), null);
    assert.deepEqual(await st.putDevice(id, '{}'), { ok: false, revoked: true });
  });
}

test('#7 KV generic device ops write the marker first and re-check after writing', async () => {
  const log = [];
  const base = createMemoryStorage();
  const wrapped = { ...base, put: async (k, v, o) => { log.push(`put ${k}`); return base.put(k, v, o); }, delete: async (k) => { log.push(`del ${k}`); return base.delete(k); } };
  const st = deviceOps(wrapped);
  await st.revokeDevice('device-aaaa9', 1);
  assert.deepEqual(log, ['put revoked/device-aaaa9', 'del dev/device-aaaa9']);
  assert.deepEqual(await st.putDevice('device-aaaa9', '{}'), { ok: false, revoked: true });
});

test('#7 token lifetime: default 15 min, 24 h cap, configurable lower cap', async () => {
  const s = setup();
  const tok = await signToken({ sub: 'device-aaaa1', scope: 'ro' }, SECRET); // default exp = now+900 (real clock)
  const claims = JSON.parse(Buffer.from(tok.split('.')[0], 'base64url'));
  assert.ok(Math.abs(claims.exp - (Math.floor(Date.now() / 1000) + 900)) <= 2);
  const mk = (ttl) => signToken({ sub: 'device-aaaa1', scope: 'ro', exp: nowS(s) + ttl }, SECRET);
  assert.equal((await s.call('GET', '/v1/devices', { tok: await mk(86400) })).status, 200);
  assert.equal((await s.call('GET', '/v1/devices', { tok: await mk(86401) })).status, 401);
  const t = setup({}, { MAX_TOKEN_LIFETIME_SECONDS: '900' });
  assert.equal((await t.call('GET', '/v1/devices', { tok: await signToken({ sub: 'device-aaaa1', scope: 'ro', exp: nowS(t) + 901 }, SECRET) })).status, 401);
});

test('#8 ro/rw see only their own device entry; admin sees all', async () => {
  const s = setup();
  for (const id of ['device-aaaa1', 'device-bbbb2']) await s.call('PUT', `/v1/devices/${id}`, { body: { label: id, wrapped: 'QUJD' } });
  const ro = await (await s.call('GET', '/v1/devices', { tok: await s.token('device-bbbb2', 'ro') })).json();
  assert.deepEqual(ro.devices.map((d) => d.id), ['device-bbbb2']);
  const none = await (await s.call('GET', '/v1/devices', { tok: await s.token('device-cccc3', 'rw') })).json();
  assert.deepEqual(none.devices, []);
  const all = await (await s.call('GET', '/v1/devices')).json();
  assert.equal(all.devices.length, 2);
});

test('#9 file If-Match: optional, 409 on mismatch, 400 malformed, 428 when required', async () => {
  const s = setup();
  const p = `/v1/files/${fid('a')}`;
  assert.equal((await s.call('PUT', p, { body: new Uint8Array(3) })).status, 200); // no header still allowed
  assert.equal((await s.call('PUT', p, { body: new Uint8Array(3), headers: { 'if-match': '"0"' } })).status, 409); // exists
  assert.equal((await s.call('PUT', p, { body: new Uint8Array(3), headers: { 'if-match': '"7"' } })).status, 409);
  assert.equal((await s.call('PUT', p, { body: new Uint8Array(3), headers: { 'if-match': 'x' } })).status, 400);
  assert.equal((await s.call('PUT', p, { body: new Uint8Array(3), headers: { 'if-match': '"1"' } })).status, 200);
  assert.equal((await s.call('DELETE', p, { headers: { 'if-match': '"1"' } })).status, 409); // now rev 2
  assert.equal((await s.call('DELETE', p, { headers: { 'if-match': '"2"' } })).status, 204);
  assert.equal((await s.call('PUT', `/v1/files/${fid('b')}`, { body: new Uint8Array(1), headers: { 'if-match': '0' } })).status, 200);
  const r = setup({}, { REQUIRE_FILE_IF_MATCH: '1' });
  assert.equal((await r.call('PUT', p, { body: new Uint8Array(3) })).status, 428);
});

test('#9 per-account file count and total size quotas', async () => {
  const s = setup({}, { MAX_FILES: '2', MAX_TOTAL_FILE_BYTES: '10' });
  const put = (c, n) => s.call('PUT', `/v1/files/${fid(c)}`, { body: new Uint8Array(n) });
  assert.equal((await put('a', 4)).status, 200);
  assert.equal((await put('b', 4)).status, 200);
  assert.equal((await put('c', 1)).status, 413); // count
  assert.equal((await put('a', 6)).status, 200); // replace within total (6+4)
  assert.equal((await put('a', 7)).status, 413); // total
  assert.equal((await put('b', 4)).status, 200); // replace at the count limit is fine
});

test('#10 strict base64url: non-canonical encodings are rejected', async () => {
  const s = setup();
  const good = await s.token('device-aaaa1', 'ro');
  assert.equal((await s.call('GET', '/v1/state', { tok: good })).status, 404);
  const [p, sig] = good.split('.');
  // The final char of an unpadded 43-char HMAC encoding carries 2 unused bits; flip them.
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  const last = alphabet.indexOf(sig.at(-1));
  const variant = sig.slice(0, -1) + alphabet[last ^ 1];
  assert.notEqual(variant, sig);
  assert.equal((await s.call('GET', '/v1/state', { tok: `${p}.${variant}` })).status, 401);
  assert.equal((await s.call('GET', '/v1/state', { tok: `${p}.${sig}A` })).status, 401);
});

test('#10 aud / iss / kid enforced; TOKEN_SECRETS rotation by kid', async () => {
  const s = setup({}, { TOKEN_AUD: 'api', TOKEN_ISS: 'minter' });
  const mint = (over) => signToken({ sub: 'device-aaaa1', scope: 'ro', exp: nowS(s) + 60, aud: 'api', iss: 'minter', ...over }, SECRET);
  assert.equal((await s.call('GET', '/v1/state', { tok: await mint({}) })).status, 404);
  assert.equal((await s.call('GET', '/v1/state', { tok: await mint({ aud: 'other' }) })).status, 401);
  assert.equal((await s.call('GET', '/v1/state', { tok: await mint({ iss: 'evil' }) })).status, 401);
  assert.equal((await s.call('GET', '/v1/state', { tok: await mint({ kid: 'nope' }) })).status, 401);
  const S2 = 'z'.repeat(40);
  const r = setup({}, { TOKEN_SECRET: undefined, TOKEN_SECRETS: JSON.stringify({ k1: SECRET, k2: S2 }) });
  const m2 = (kid, sec) => signToken({ sub: 'device-aaaa1', scope: 'ro', exp: nowS(r) + 60, kid }, sec);
  assert.equal((await r.call('GET', '/v1/state', { tok: await m2('k1', SECRET) })).status, 404);
  assert.equal((await r.call('GET', '/v1/state', { tok: await m2('k2', S2) })).status, 404);
  assert.equal((await r.call('GET', '/v1/state', { tok: await m2('k2', SECRET) })).status, 401); // kid/secret mismatch
  assert.equal((await r.call('GET', '/v1/state', { tok: await m2('default', SECRET) })).status, 401); // unknown kid
  // direct call with proto-pollution style kid
  const tok = await m2('__proto__', SECRET);
  assert.equal(await verifyToken(new Request(BASE, { headers: { authorization: `Bearer ${tok}` } }), { TOKEN_SECRETS: { k1: SECRET } }, { storage: createMemoryStorage(), now: () => r.clock.t }), null);
});
