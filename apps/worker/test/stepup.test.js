// SPDX-License-Identifier: Apache-2.0
// All assertions here are SYNTHETIC (see webauthn-fixture.js). Real authenticators/browsers are NOT exercised.
import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign, verify as nodeVerify, randomBytes } from 'node:crypto';
import { signRequest } from '../../../packages/agent-identity/src/index.js';
import { ROUTE_STEPUP, ROUTE_OPERATION, STEPUP_ACTIONS } from '../../../packages/anomaly-engine/src/operations.js';
import { ROUTE_TEMPLATES } from '../src/index.js';
import { derToRawEs256, STEPUP_MAX_CREDENTIALS } from '../src/stepup.js';
import { setup, BASE, SECRET, b64 } from './helpers.js';
import { createFakeD1 } from './helpers-d1.js';
import { createAuthenticator } from './webauthn-fixture.js';

const claims = (t) => JSON.parse(Buffer.from(t.split('.')[0], 'base64url').toString());
const userTok = (s, sub = 'device-aaaa1', scope = 'admin') => s.token(sub, scope, 600, 'user');
const post = (s, path, body, tok) => s.call('POST', path, { body, tok, su: false });

async function enroll(s, auth, tok) {
  return post(s, '/v1/stepup/credential', { credentialId: auth.credentialId, publicKey: auth.publicKey }, tok ?? await userTok(s));
}
async function challenge(s, action, tok) {
  const r = await post(s, '/v1/stepup/challenge', { action }, tok ?? await userTok(s));
  assert.equal(r.status, 201, await r.clone().text());
  return (await r.json()).challenge;
}
const verify = (s, a, tok) => userTok(s).then((t) => post(s, '/v1/stepup/verify', a, tok ?? t));
/** Full flow; returns the verify Response. */
async function flow(s, auth, action = 'delete', over = {}, tok) {
  const ch = await challenge(s, action, tok);
  return verify(s, auth.assert(over.challenge ?? ch, over), tok);
}
async function mint(s, auth, action = 'delete', tok) {
  const r = await flow(s, auth, action, {}, tok);
  assert.equal(r.status, 200, await r.clone().text());
  return (await r.json()).token;
}
async function ready(opts = {}, envOver = {}) {
  const s = setup(opts, envOver);
  const auth = createAuthenticator();
  assert.equal((await enroll(s, auth)).status, 201);
  return { s, auth };
}
const fileId = 'F'.repeat(20);
const del = (s, su, tok) => s.call('DELETE', `/v1/files/${fileId}`, { tok, su, headers: su ? { 'x-stepup-token': su } : {} });

test('happy path: valid assertion mints a 5 minute user step-up token that unlocks exactly that action', async () => {
  const { s, auth } = await ready();
  await s.call('PUT', `/v1/files/${fileId}`, { body: new Uint8Array(3) });
  const r = await flow(s, auth, 'delete');
  assert.equal(r.status, 200);
  assert.equal(r.headers.get('cache-control'), 'no-store');
  const m = await r.json();
  const c = claims(m.token);
  assert.equal(c.stepup, true);
  assert.equal(c.act, 'delete');
  assert.equal(c.role, 'user');
  assert.equal(c.scope, 'admin');
  assert.equal(c.sub, 'device-aaaa1');
  assert.equal(c.exp, Math.floor(s.clock.t / 1000) + 300);
  assert.equal(m.ttlSeconds, 300);
  const bearer = await userTok(s);
  assert.equal((await del(s, undefined, bearer)).status, 403, 'bearer alone is not enough');
  assert.equal((await del(s, m.token, bearer)).status, 204);
  const ev = s.events.filter((e) => e.route === '/v1/stepup/verify').at(-1);
  assert.equal(ev.status, 200);
  assert.equal(ev.stepupAction, 'delete');
});

test('a step-up token is never a bearer token', async () => {
  const { s, auth } = await ready();
  const t = await mint(s, auth);
  assert.equal((await s.call('GET', '/v1/history', { tok: t })).status, 401);
});

const FAILS = {
  'wrong challenge': { challenge: 'A'.repeat(43) },
  'wrong type': { type: 'webauthn.create' },
  'wrong origin': { origin: 'https://evil.example' },
  'origin with port': { origin: 'https://aegistor.test:8443' },
  'wrong rpIdHash': { rpId: 'evil.example' },
  'UP missing': { flags: 0x04 },
  'UV missing': { flags: 0x01 },
  'neither flag': { flags: 0x00 },
  'AT flag set': { flags: 0x45 },
  'cross-origin iframe': { extraClientData: { crossOrigin: true } },
  'topOrigin present': { extraClientData: { topOrigin: 'https://evil.example' } },
  'bad signature': { tamper: 'sig' },
  'unknown credential id': { credentialId: Buffer.from(randomBytes(32)).toString('base64url') },
  'signed by another key': { key: generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey },
  'ieee-p1363 signature (not DER)': { ieee: true },
};
test('every verification failure is the same generic 401, audited with a non-secret reason', async () => {
  const { s, auth } = await ready();
  const bodies = new Set();
  for (const [name, over] of Object.entries(FAILS)) {
    s.events.length = 0;
    const r = await flow(s, auth, 'delete', over);
    assert.equal(r.status, 401, name);
    bodies.add(await r.text());
    const ev = s.events.at(-1);
    assert.equal(ev.status, 401);
    assert.match(ev.reason, /^[a-z_]+$/, name);
  }
  assert.equal(bodies.size, 1);
  assert.match([...bodies][0], /stepup_failed/);
});

test('replayed assertion/challenge is rejected; the challenge is single use', async () => {
  const { s, auth } = await ready();
  const ch = await challenge(s, 'delete');
  const a = auth.assert(ch);
  assert.equal((await verify(s, a)).status, 200);
  assert.equal((await verify(s, a)).status, 401);
  assert.equal((await verify(s, auth.assert(ch))).status, 401);
});

test('a failed attempt burns the challenge (no retries against one challenge)', async () => {
  const { s, auth } = await ready();
  const ch = await challenge(s, 'delete');
  assert.equal((await verify(s, auth.assert(ch, { tamper: 'sig' }))).status, 401);
  assert.equal((await verify(s, auth.assert(ch))).status, 401);
});

test('expired challenge (2 min) is rejected', async () => {
  const { s, auth } = await ready();
  const ch = await challenge(s, 'delete');
  s.clock.t += 121_000;
  assert.equal((await verify(s, auth.assert(ch))).status, 401);
  assert.equal(s.events.at(-1).reason, 'challenge_expired');
  const ch2 = await challenge(s, 'delete');
  s.clock.t += 119_000;
  assert.equal((await verify(s, auth.assert(ch2))).status, 200);
});

test('expired step-up token (5 min) is rejected; overlong lifetimes never validate', async () => {
  const { s, auth } = await ready();
  const t = await mint(s, auth);
  const bearer = await userTok(s);
  s.clock.t += 299_000;
  assert.notEqual((await del(s, t, bearer)).status, 403);
  s.clock.t += 2_000;
  assert.equal((await del(s, t, await userTok(s))).status, 403);
  const long = await s.stepupToken('delete', { ttl: 301 });
  assert.equal((await del(s, long, await userTok(s))).status, 403);
});

test('token for another action, another device, a higher scope, or an agent role is rejected', async () => {
  const { s, auth } = await ready();
  const keyTok = await mint(s, auth, 'key_change');
  const bearer = await userTok(s);
  assert.equal((await del(s, keyTok, bearer)).status, 403, 'key_change token cannot delete');
  const delTok = await mint(s, auth, 'delete');
  assert.equal((await s.call('DELETE', '/v1/devices/device-zzzz1', { tok: bearer, su: false, headers: { 'x-stepup-token': delTok } })).status, 403, 'delete token cannot change keys');
  assert.equal((await del(s, await s.stepupToken('delete', { sub: 'device-other1' }), bearer)).status, 403, 'other device');
  const rwBearer = await userTok(s, 'device-aaaa1', 'rw');
  assert.equal((await del(s, await s.stepupToken('delete', { scope: 'admin' }), rwBearer)).status, 403, 'scope above bearer');
  assert.notEqual((await del(s, await s.stepupToken('delete', { scope: 'rw' }), rwBearer)).status, 403, 'equal scope ok');
  assert.equal((await del(s, await s.stepupToken('delete', { role: 'agent' }), bearer)).status, 403, 'agent role');
  assert.equal((await del(s, 'garbage', bearer)).status, 403);
});

test('step-up scope is inherited from the bearer, never above it', async () => {
  const { s, auth } = await ready();
  const rw = await userTok(s, 'device-rw001', 'rw');
  const t = await mint(s, auth, 'delete', rw);
  assert.equal(claims(t).scope, 'rw');
  assert.equal(claims(t).sub, 'device-rw001');
});

test('agents can never obtain step-up: agent-role bearer, no-role bearer and signed requests', async () => {
  const { s, auth } = await ready();
  const agentTok = await s.token('device-aaaa1', 'admin', 600, 'agent');
  const plain = await s.token('device-aaaa1', 'admin');
  for (const tok of [agentTok, plain]) {
    for (const [path, body] of [['/v1/stepup/challenge', { action: 'delete' }], ['/v1/stepup/verify', {}], ['/v1/stepup/credential', { credentialId: auth.credentialId, publicKey: auth.publicKey }]]) {
      const r = await post(s, path, body, tok);
      assert.equal(r.status, 403, path);
      assert.equal((await r.json()).error.code, 'human_required');
    }
    // even with a (stolen) valid step-up token, a non-user bearer cannot reach sensitive routes
    const good = await s.stepupToken('delete');
    const r = await del(s, good, tok);
    assert.equal(r.status, 403);
    assert.equal((await r.json()).error.code, 'stepup_required');
  }
  // isUser hook cannot promote an agent-role token into the step-up endpoints
  const hooked = setup({ isUser: () => true });
  assert.equal((await post(hooked, '/v1/stepup/challenge', { action: 'delete' }, await hooked.token('device-aaaa1', 'admin', 600, 'agent'))).status, 403);
});

test('signed-agent requests are rejected on sensitive and step-up routes even with a user bearer and a valid step-up token', async () => {
  const kp = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
  const jwk = await crypto.subtle.exportKey('jwk', kp.publicKey);
  const { createMemoryReplayCache } = await import('../../../packages/agent-identity/src/index.js');
  const s = setup({ resolveKey: async () => jwk, replayCache: createMemoryReplayCache() });
  const auth = createAuthenticator();
  assert.equal((await enroll(s, auth)).status, 201);
  const good = await mint(s, auth, 'delete');
  const bearer = await userTok(s);
  const signed = async (method, path, body) => {
    const sig = await signRequest({ method, url: BASE + path, headers: {} }, { privateKey: kp.privateKey, keyid: 'k1', signatureAgent: 'https://agent.example', created: Math.floor(s.clock.t / 1000), ...(body ? { body } : {}) });
    return s.handle(new Request(BASE + path, { method, headers: { ...sig, authorization: `Bearer ${bearer}`, 'x-stepup-token': good }, ...(body ? { body } : {}) }), s.env);
  };
  const a = await signed('DELETE', `/v1/files/${fileId}`);
  assert.equal(a.status, 403);
  assert.equal((await a.json()).error.code, 'stepup_required');
  const b = await signed('POST', '/v1/stepup/challenge', JSON.stringify({ action: 'delete' }));
  assert.equal(b.status, 403);
  assert.equal((await b.json()).error.code, 'human_required');
  assert.equal(s.events.at(-1).actorKind, 'declared');
});

test('403 stepup_required carries a non-secret hint', async () => {
  const { s } = await ready();
  const r = await s.call('DELETE', `/v1/files/${fileId}`, { tok: await userTok(s), su: false });
  assert.equal(r.status, 403);
  const b = await r.json();
  assert.equal(b.error.code, 'stepup_required');
  assert.equal(b.stepup.action, 'delete');
  assert.match(b.stepup.hint, /passkey/i);
});

test('challenge: bound to device and action, 32 random bytes, hash-only storage, TTL 2 minutes', async () => {
  const { s, auth } = await ready();
  const r = await post(s, '/v1/stepup/challenge', { action: 'export' }, await userTok(s));
  const b = await r.json();
  assert.match(b.challenge, /^[A-Za-z0-9_-]{43}$/);
  assert.equal(b.ttlSeconds, 120);
  assert.equal(b.expires, Math.floor(s.clock.t / 1000) + 120);
  assert.deepEqual(b.allowCredentials, [auth.credentialId]);
  assert.equal(b.rpId, 'aegistor.test');
  assert.notEqual(await challenge(s, 'export'), b.challenge);
  // bound to the device: another device's bearer cannot redeem it
  const other = await userTok(s, 'device-other1');
  assert.equal((await post(s, '/v1/stepup/verify', auth.assert(b.challenge), other)).status, 401);
  assert.equal(s.events.at(-1).reason, 'challenge_subject');
  // action vocabulary is closed
  for (const bad of ['everything', '', 'DELETE', undefined, 5]) assert.equal((await post(s, '/v1/stepup/challenge', { action: bad }, await userTok(s))).status, 422);
  assert.equal((await post(s, '/v1/stepup/challenge', { action: 'delete', x: 1 }, await userTok(s))).status, 422);
  // stored hash-only: no raw challenge anywhere in storage
  const dump = JSON.stringify(await Promise.all((await s.storage.list('')).map(async (k) => (await s.storage.get(k.key)).value)));
  const keys = (await s.storage.list('')).map((k) => k.key).join(' ');
  assert.ok(!dump.includes(b.challenge) && !keys.includes(b.challenge));
  const chalKeys = (await s.storage.list('stepup/chal/')).map((k) => k.key);
  assert.ok(chalKeys.length >= 1 && chalKeys.every((k) => /^stepup\/chal\/[0-9a-f]{64}$/.test(k)));
});

test('challenge requires an enrolled credential', async () => {
  const s = setup();
  const r = await post(s, '/v1/stepup/challenge', { action: 'delete' }, await userTok(s));
  assert.equal(r.status, 409);
});

test('signCount: increases are stored, equal/regressing counts are rejected, zero stays allowed for synced passkeys', async () => {
  const { s, auth } = await ready();
  const go = async (count) => (await flow(s, auth, 'delete', { count })).status;
  assert.equal(await go(0), 200);
  assert.equal(await go(0), 200, 'synced passkeys always report 0');
  assert.equal(await go(5), 200);
  assert.equal(await go(5), 401, 'equal');
  assert.equal(s.events.at(-1).reason, 'sign_count');
  assert.equal(await go(4), 401, 'regression');
  assert.equal(await go(0), 401, 'drop to zero after counting');
  assert.equal(await go(6), 200);
  assert.equal(await go(0xffffffff), 200);
});

test('concurrent verify of ONE challenge yields exactly one success (memory storage)', async () => {
  const { s, auth } = await ready();
  const ch = await challenge(s, 'delete');
  const a = auth.assert(ch);
  const bearer = await userTok(s);
  const rs = await Promise.all(Array.from({ length: 8 }, () => post(s, '/v1/stepup/verify', a, bearer)));
  assert.equal(rs.filter((r) => r.status === 200).length, 1);
  assert.equal(rs.filter((r) => r.status === 401).length, 7);
});

test('concurrent verify of ONE challenge yields exactly one success (D1, forced interleaving)', async () => {
  const d1 = createFakeD1();
  d1.beforeRun = async () => { await new Promise((r) => setImmediate(r)); };
  const { s, auth } = await ready({ storage: () => d1 }, { AEGISTOR_D1: d1 });
  const ch = await challenge(s, 'delete');
  const a = auth.assert(ch);
  const bearer = await userTok(s);
  const rs = await Promise.all(Array.from({ length: 8 }, () => post(s, '/v1/stepup/verify', a, bearer)));
  assert.equal(rs.filter((r) => r.status === 200).length, 1);
  // a same-count race over TWO challenges: the signCount CAS lets only one through
  const c1 = await challenge(s, 'delete');
  const c2 = await challenge(s, 'delete');
  const [x, y] = await Promise.all([
    post(s, '/v1/stepup/verify', auth.assert(c1, { count: 9 }), bearer),
    post(s, '/v1/stepup/verify', auth.assert(c2, { count: 9 }), bearer),
  ]);
  assert.deepEqual([x.status, y.status].sort(), [200, 401]);
});

test('D1: full flow works against the SQLite-backed fake', async () => {
  const d1 = createFakeD1();
  const { s, auth } = await ready({ storage: () => d1 }, { AEGISTOR_D1: d1 });
  assert.ok(claims(await mint(s, auth)).stepup);
});

test('no secret appears in audit events or anomaly output', async () => {
  const anomaly = [];
  const { s, auth } = await ready({ anomaly: (e) => anomaly.push(e) });
  const ch = await challenge(s, 'delete');
  const a = auth.assert(ch, { tamper: 'sig' });
  await verify(s, a);
  const good = await mint(s, auth);
  const blob = JSON.stringify([s.events, anomaly]);
  for (const secret of [ch, a.signature, a.clientDataJSON, a.authenticatorData, good, await userTok(s), SECRET, auth.publicKey, auth.credentialId]) {
    assert.ok(!blob.includes(secret), 'leaked');
  }
  assert.ok(s.events.some((e) => e.reason === 'signature'));
});

test('credential enrollment: strict validation, cap, duplicates, listing and removal', async () => {
  const s = setup();
  const bearer = await userTok(s);
  const a = createAuthenticator();
  const enr = (body, tok = bearer) => post(s, '/v1/stepup/credential', body, tok);
  const p384 = generateKeyPairSync('ec', { namedCurve: 'P-384' }).publicKey.export({ type: 'spki', format: 'der' });
  const ed = generateKeyPairSync('ed25519').publicKey.export({ type: 'spki', format: 'der' });
  const goodKey = Buffer.from(a.publicKey, 'base64url');
  const bads = [
    { credentialId: a.credentialId },
    { credentialId: a.credentialId, publicKey: a.publicKey, extra: 1 },
    { credentialId: 'short', publicKey: a.publicKey },
    { credentialId: a.credentialId + '=', publicKey: a.publicKey },
    { credentialId: 'A'.repeat(1400), publicKey: a.publicKey },
    { credentialId: a.credentialId, publicKey: p384.toString('base64url') },
    { credentialId: a.credentialId, publicKey: ed.toString('base64url') },
    { credentialId: a.credentialId, publicKey: Buffer.concat([goodKey, Buffer.from([0])]).toString('base64url') },
    { credentialId: a.credentialId, publicKey: Buffer.from(goodKey.subarray(0, 90)).toString('base64url') },
    { credentialId: a.credentialId, publicKey: 5 },
    { credentialId: a.credentialId, publicKey: Buffer.alloc(91).toString('base64url') },
    [], 'nope',
  ];
  for (const b of bads) assert.equal((await enr(b)).status, 422, JSON.stringify(b).slice(0, 60));
  assert.equal((await s.storage.list('stepup/cred/')).length, 0);
  assert.equal((await enr({ credentialId: a.credentialId, publicKey: a.publicKey })).status, 201);
  // after the first credential, enrollment is a key change and needs step-up
  const b2 = createAuthenticator();
  const body2 = { credentialId: b2.credentialId, publicKey: b2.publicKey };
  const r = await post(s, '/v1/stepup/credential', body2, bearer);
  assert.equal(r.status, 403);
  assert.equal((await r.json()).error.code, 'stepup_required');
  const su = await mint(s, a, 'key_change');
  const withSu = (method, path, body) => s.call(method, path, { body, tok: bearer, su: false, headers: { 'x-stepup-token': su } });
  assert.equal((await withSu('POST', '/v1/stepup/credential', body2)).status, 201);
  assert.equal((await withSu('POST', '/v1/stepup/credential', body2)).status, 409, 'duplicate');
  const list = await (await s.call('GET', '/v1/stepup/credential', { tok: bearer, su: false })).json();
  assert.deepEqual(list.credentials.map((c) => c.id).sort(), [a.credentialId, b2.credentialId].sort());
  assert.ok(!JSON.stringify(list).includes(a.publicKey));
  // cap
  for (let i = 2; i < STEPUP_MAX_CREDENTIALS; i++) {
    const x = createAuthenticator();
    assert.equal((await withSu('POST', '/v1/stepup/credential', { credentialId: x.credentialId, publicKey: x.publicKey })).status, 201);
  }
  const extra = createAuthenticator();
  assert.equal((await withSu('POST', '/v1/stepup/credential', { credentialId: extra.credentialId, publicKey: extra.publicKey })).status, 409);
  // delete needs step-up; unknown is 404; malformed id is 400; non-admin is 403
  const path = `/v1/stepup/credential/${b2.credentialId}`;
  assert.equal((await s.call('DELETE', path, { tok: bearer, su: false })).status, 403);
  assert.equal((await withSu('DELETE', path)).status, 204);
  assert.equal((await withSu('DELETE', path)).status, 404);
  assert.equal((await withSu('DELETE', '/v1/stepup/credential/bad!id')).status, 400);
  const rwUser = await userTok(s, 'device-aaaa1', 'rw');
  assert.equal((await s.call('GET', '/v1/stepup/credential', { tok: rwUser, su: false })).status, 403);
  // a deleted credential can no longer mint
  assert.equal((await flow(s, b2, 'delete')).status, 401);
});

test('PUBLIC_URL / STEPUP_ORIGIN / STEPUP_RP_ID control the expected origin and RP ID', async () => {
  const a = createAuthenticator({ origin: 'https://vault.example.com', rpId: 'vault.example.com' });
  const s = setup({}, { PUBLIC_URL: 'https://vault.example.com/prefix' });
  await enroll(s, a);
  assert.equal((await flow(s, a, 'delete')).status, 200);
  const wrong = createAuthenticator(); // aegistor.test origin
  const s2 = setup({}, { PUBLIC_URL: 'https://vault.example.com' });
  await enroll(s2, wrong);
  assert.equal((await flow(s2, wrong, 'delete')).status, 401);
  // separate web origin with a parent-domain RP ID
  const web = createAuthenticator({ origin: 'https://app.example.com', rpId: 'example.com' });
  const s3 = setup({}, { STEPUP_ORIGIN: 'https://app.example.com', STEPUP_RP_ID: 'example.com' });
  await enroll(s3, web);
  assert.equal((await flow(s3, web, 'delete')).status, 200);
  // an RP ID unrelated to the origin is a misconfiguration: fail (500), not open
  const s4 = setup({}, { STEPUP_RP_ID: 'unrelated.org' });
  assert.equal((await post(s4, '/v1/stepup/challenge', { action: 'delete' }, await userTok(s4))).status, 500);
});

test('malformed verify bodies are the generic 401', async () => {
  const { s, auth } = await ready();
  const ch = await challenge(s, 'delete');
  const good = auth.assert(ch);
  const bodies = [{}, { ...good, extra: 1 }, { ...good, signature: 'x' }, { ...good, clientDataJSON: '!!' }, { ...good, authenticatorData: 'AAAA' },
    { ...good, signature: 'A'.repeat(200) }, '{not json', { ...good, credentialId: 7 }];
  const texts = new Set();
  for (const b of bodies) { const r = await verify(s, b); assert.equal(r.status, 401); texts.add(await r.text()); }
  assert.equal(texts.size, 1);
  assert.equal((await verify(s, good)).status, 200, 'malformed attempts did not burn the challenge');
});

test('DER -> raw ES256 conversion matches node (random signatures) and rejects non-canonical encodings', () => {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  for (let i = 0; i < 200; i++) {
    const m = randomBytes(16);
    const der = sign('sha256', m, { key: privateKey, dsaEncoding: 'der' });
    const raw = derToRawEs256(new Uint8Array(der));
    assert.equal(raw.length, 64);
    assert.ok(nodeVerify('sha256', m, { key: publicKey, dsaEncoding: 'ieee-p1363' }, raw));
  }
  const ok = Uint8Array.from([0x30, 6, 2, 1, 1, 2, 1, 2]);
  assert.ok(derToRawEs256(ok));
  const cases = {
    trailing: [0x30, 6, 2, 1, 1, 2, 1, 2, 0], badLen: [0x30, 7, 2, 1, 1, 2, 1, 2], negative: [0x30, 6, 2, 1, 0x81, 2, 1, 2],
    nonMinimal: [0x30, 7, 2, 2, 0, 1, 2, 1, 2], zeroLen: [0x30, 5, 2, 0, 2, 1, 2], notSeq: [0x31, 6, 2, 1, 1, 2, 1, 2],
    tooBig: [0x30, 71, 2, 34, ...new Array(34).fill(1), 2, 33, ...new Array(33).fill(1)], empty: [],
  };
  for (const [k, v] of Object.entries(cases)) assert.equal(derToRawEs256(Uint8Array.from(v)), null, k);
});

// ---- route / operation parity -------------------------------------------------------------------------------------

test('parity: every worker route is declared in ROUTE_STEPUP and ROUTE_OPERATION, with no stale entries', () => {
  const routes = ROUTE_TEMPLATES.map((r) => `${r.method} ${r.route}`).sort();
  assert.deepEqual(Object.keys(ROUTE_STEPUP).sort(), routes);
  assert.deepEqual(Object.keys(ROUTE_OPERATION).sort(), routes);
  for (const v of Object.values(ROUTE_STEPUP)) assert.ok(v === null || STEPUP_ACTIONS.includes(v));
  // deletes and key/credential management can never be declared "no step-up"
  for (const [k, op] of Object.entries(ROUTE_OPERATION)) if (op === 'delete') assert.ok(ROUTE_STEPUP[k], k);
  for (const k of routes) if (/^(PUT|DELETE) \/v1\/devices|stepup\/credential/.test(k) && !k.startsWith('GET')) assert.ok(ROUTE_STEPUP[k], k);
});

test('parity: every declared-sensitive route rejects a user admin bearer without a token and accepts the matching token', async () => {
  const { s } = await ready();
  const concrete = (route) => route.replace(':id', route.includes('stepup') ? 'A'.repeat(22) : route.includes('files') ? fileId : 'device-zzzz1');
  let n = 0;
  for (const { method, route } of ROUTE_TEMPLATES) {
    const need = ROUTE_STEPUP[`${method} ${route}`];
    if (!need) continue;
    n++;
    if (route === '/v1/stepup/credential' && method === 'POST') continue; // bootstrap exemption is covered above
    const path = concrete(route);
    const without = await s.call(method, path, { tok: await userTok(s), su: false, body: method === 'PUT' ? { label: 'x', wrapped: 'QUJD' } : undefined });
    assert.equal(without.status, 403, `${method} ${route}`);
    assert.equal((await without.json()).error.code, 'stepup_required');
    const withTok = await s.call(method, path, { tok: await userTok(s), su: need, body: method === 'PUT' ? { label: 'x', wrapped: 'QUJD' } : undefined, headers: { 'x-stepup-token': await s.stepupToken(need) } });
    assert.notEqual(withTok.status, 403, `${method} ${route} with token`);
    // agent bearer + valid token still refused
    const agent = await s.call(method, path, { tok: await s.token(), su: false, headers: { 'x-stepup-token': await s.stepupToken(need) } });
    assert.equal(agent.status, 403, `${method} ${route} agent`);
  }
  assert.ok(n >= 4);
});

test('parity: a route missing from the declaration table fails closed', async () => {
  // simulate a future route without a declaration: lookup yields undefined, which the handler treats as an error
  const { stepupForRoute } = await import('../../../packages/anomaly-engine/src/operations.js');
  assert.equal(stepupForRoute('GET', '/v1/new-route'), undefined);
});

test('CORS preflight allows the X-Stepup-Token header', async () => {
  const s = setup();
  const r = await s.handle(new Request(BASE + '/v1/files/' + fileId, { method: 'OPTIONS', headers: { origin: 'https://app.example.com' } }), s.env);
  assert.match(r.headers.get('access-control-allow-headers'), /X-Stepup-Token/);
});

void b64;

// ---- role "user" can only come from a human session ---------------------------------------------------------------

test('pairing: an agent (no-role / agent-role / signed) admin token cannot mint a role "user" pairing; a human admin can', async () => {
  const s = setup();
  const plain = await s.token('device-aaaa1', 'admin');
  const agent = await s.token('device-aaaa1', 'admin', 600, 'agent');
  for (const tok of [plain, agent]) {
    for (const body of [undefined, { role: 'user' }]) {
      const r = await s.call('POST', '/v1/pair', { tok, su: false, body });
      assert.equal(r.status, 403);
      assert.equal((await r.json()).error.code, 'human_required');
    }
  }
  assert.equal((await s.storage.list('pair/')).length, 0, 'nothing was minted');
  // an agent may still mint role "agent" pairings, whose redeemed token has NO role user
  const ag = await s.call('POST', '/v1/pair', { tok: agent, su: false, body: { role: 'agent' } });
  assert.equal(ag.status, 201);
  const red = await (await s.call('POST', '/v1/pair/redeem', { tok: null, body: { code: (await ag.json()).code } })).json();
  assert.equal(red.role, 'agent');
  const chal = await post(s, '/v1/stepup/challenge', { action: 'delete' }, red.token);
  assert.equal(chal.status, 403);
  // a human admin gets a role "user" rw token, never admin
  const hu = await s.call('POST', '/v1/pair', { tok: await userTok(s), su: false, body: {} });
  assert.equal(hu.status, 201);
  const ok = await (await s.call('POST', '/v1/pair/redeem', { tok: null, body: { code: (await hu.json()).code } })).json();
  assert.deepEqual([ok.role, ok.scope], ['user', 'rw']);
  assert.equal(claims(ok.token).role, 'user');
  // that paired device is human enough for step-up challenges once a credential exists (but not to enroll: admin only)
  const auth = createAuthenticator();
  await enroll(s, auth);
  assert.equal((await post(s, '/v1/stepup/challenge', { action: 'delete' }, ok.token)).status, 201);
  assert.equal((await post(s, '/v1/stepup/credential', { credentialId: auth.credentialId, publicKey: auth.publicKey }, ok.token)).status, 403);
});

test('a signed agent request cannot create a role "user" pairing even with a user-role admin bearer', async () => {
  const kp = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
  const jwk = await crypto.subtle.exportKey('jwk', kp.publicKey);
  const { createMemoryReplayCache } = await import('../../../packages/agent-identity/src/index.js');
  const s = setup({ resolveKey: async () => jwk, replayCache: createMemoryReplayCache() });
  const body = JSON.stringify({});
  const sig = await signRequest({ method: 'POST', url: BASE + '/v1/pair', headers: {} }, { privateKey: kp.privateKey, keyid: 'k1', signatureAgent: 'https://agent.example', created: Math.floor(s.clock.t / 1000), body });
  const r = await s.handle(new Request(BASE + '/v1/pair', { method: 'POST', body, headers: { ...sig, authorization: `Bearer ${await userTok(s)}` } }), s.env);
  assert.equal(r.status, 403);
  assert.equal((await s.storage.list('pair/')).length, 0);
});

test('first enrollment needs an admin-scope role "user" bearer, not an agent, not rw', async () => {
  const s = setup();
  const a = createAuthenticator();
  const body = { credentialId: a.credentialId, publicKey: a.publicKey };
  for (const tok of [await s.token('device-aaaa1', 'admin'), await s.token('device-aaaa1', 'admin', 600, 'agent'), await userTok(s, 'device-aaaa1', 'rw'), await userTok(s, 'device-aaaa1', 'ro')]) {
    assert.equal((await post(s, '/v1/stepup/credential', body, tok)).status, 403);
  }
  assert.equal((await s.storage.list('stepup/cred/')).length, 0);
  assert.equal((await post(s, '/v1/stepup/credential', body, await userTok(s))).status, 201);
});
