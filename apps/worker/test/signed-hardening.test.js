// SPDX-License-Identifier: Apache-2.0
import test from 'node:test';
import assert from 'node:assert/strict';
import { signRequest } from '../../../packages/agent-identity/src/index.js';
import { createD1ReplayStore, createMemoryReplayStore } from '../src/replay-store.js';
import { parseAgentKeys, createEnvKeyResolver } from '../src/keys.js';
import { signToken } from '../src/auth.js';
import { createFakeD1 } from './helpers-d1.js';
import { setup, BASE, SECRET, envelope } from './helpers.js';

const AGENT = 'https://agent.example';
const kp = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
const jwk = await crypto.subtle.exportKey('jwk', kp.publicKey);
const T0 = 1_700_000_000;
const keysEnv = (over = {}) => ({ AGENT_KEYS: JSON.stringify({ [AGENT]: [{ keyid: 'k1', publicKey: jwk, expires: T0 + 3600, ...over }] }) });

async function signed(s, method, path, { body, signBody = body, base = BASE, headers = {}, tok } = {}) {
  const sig = await signRequest({ method, url: base + path, headers: {} }, {
    privateKey: kp.privateKey, keyid: 'k1', signatureAgent: AGENT, created: T0, ...(signBody != null ? { body: signBody } : {}),
  });
  const h = { ...sig, authorization: `Bearer ${tok ?? await s.token()}`, ...headers };
  const init = { method, headers: h };
  if (body !== undefined) init.body = body;
  return s.handle(new Request(BASE + path, init), s.env);
}
const put = (s, body, signBody, extra = {}) => signed(s, 'PUT', '/v1/state', { body, signBody, headers: { 'if-match': '0' }, ...extra });
const BODY = JSON.stringify(envelope());

// 1. body digest
test('signed PUT with matching covered Content-Digest is accepted', async () => {
  const s = setup({}, keysEnv());
  assert.equal((await put(s, BODY)).status, 200);
});
test('signed PUT without Content-Digest is 401', async () => {
  const s = setup({}, keysEnv());
  assert.equal((await put(s, BODY, null)).status, 401);
});
test('signed PUT whose body differs from the signed digest is 401', async () => {
  const s = setup({}, keysEnv());
  const r = await put(s, JSON.stringify(envelope('b3RoZXI=')), BODY);
  assert.equal(r.status, 401);
  assert.equal(s.events.at(-1).actorKind, 'invalid-signature');
});
test('signed GET without body still works; forged content-digest header (not re-signed) is 401', async () => {
  const s = setup({}, keysEnv());
  await put(s, BODY);
  assert.equal((await signed(s, 'GET', '/v1/state')).status, 200);
  const s2 = setup({}, keysEnv());
  assert.equal((await put(s2, BODY, BODY, { headers: { 'if-match': '0', 'content-digest': 'sha-256=:AAAA:' } })).status, 401);
});

// 2. replay store
for (const [name, mk] of [['d1', (now) => createD1ReplayStore(createFakeD1(), { now, purgeEvery: 1 })], ['memory', (now) => createMemoryReplayStore({ now })]]) {
  test(`replay store ${name}: claim once, expires after ttl, atomic under concurrency`, async () => {
    const clock = { t: T0 * 1000 };
    const st = mk(() => clock.t);
    assert.equal(await st.claim('a', 10), true);
    assert.equal(await st.claim('a', 10), false);
    assert.equal(await st.claim('b', 10), true);
    clock.t += 9_000;
    assert.equal(await st.claim('a', 10), false);
    clock.t += 1_000;
    assert.equal(await st.claim('a', 10), true);
    const wins = (await Promise.all(Array.from({ length: 25 }, () => st.claim('race', 60)))).filter(Boolean);
    assert.equal(wins.length, 1);
  });
}
test('d1 replay store purges expired rows', async () => {
  const db = createFakeD1();
  const clock = { t: T0 * 1000 };
  const st = createD1ReplayStore(db, { now: () => clock.t, purgeEvery: 1 });
  await st.claim('x', 5); await st.claim('y', 5);
  clock.t += 6_000;
  await st.claim('z', 5);
  const { results } = await db.prepare('SELECT key FROM replay').all();
  assert.deepEqual(results.map((r) => r.key), ['z']);
});
test('default replay cache is the D1 store when AEGISTOR_D1 is bound, shared across handlers', async () => {
  const db = createFakeD1();
  const a = setup({}, { ...keysEnv(), AEGISTOR_D1: db });
  const b = setup({}, { ...keysEnv(), AEGISTOR_D1: db });
  const sig = await signRequest({ method: 'GET', url: BASE + '/v1/state', headers: {} }, { privateKey: kp.privateKey, keyid: 'k1', signatureAgent: AGENT, created: T0 });
  const req = async (s) => s.handle(new Request(BASE + '/v1/state', { headers: { ...sig, authorization: `Bearer ${await s.token()}` } }), s.env);
  assert.equal((await req(a)).status, 404); // authenticated and served (no state yet)
  assert.equal((await req(b)).status, 401); // replay detected by the other handler via D1
  assert.equal((await db.prepare('SELECT COUNT(*) AS n FROM replay').first()).n, 1);
});

// 3. key resolver
test('AGENT_KEYS unset: fail closed', async () => {
  const s = setup();
  assert.equal((await signed(s, 'GET', '/v1/state')).status, 401);
});
test('AGENT_KEYS: unknown keyid, expired key, malformed config all 401', async () => {
  assert.equal((await signed(setup({}, keysEnv({ keyid: 'other' })), 'GET', '/v1/state')).status, 401);
  assert.equal((await signed(setup({}, keysEnv({ expires: T0 - 1 })), 'GET', '/v1/state')).status, 401);
  assert.equal((await signed(setup({}, { AGENT_KEYS: '{not json' }), 'GET', '/v1/state')).status, 401);
});
test('AGENT_KEYS shape validation and expiry', async () => {
  const good = { [AGENT]: [{ keyid: 'k', publicKey: jwk, expires: '2099-01-01T00:00:00Z' }] };
  assert.ok(parseAgentKeys(good));
  assert.equal(parseAgentKeys(''), null);
  const bad = [
    [], { [AGENT]: [] }, { 'http://x.example': good[AGENT] }, { [AGENT]: [{ keyid: 'k', publicKey: jwk }] },
    { [AGENT]: [{ keyid: 'k', publicKey: { ...jwk, d: 'x' }, expires: T0 }] },
    { [AGENT]: [{ keyid: 'k', publicKey: { ...jwk, crv: 'P-256' }, expires: T0 }] },
    { [AGENT]: [{ keyid: '', publicKey: jwk, expires: T0 }] },
    { [AGENT]: [good[AGENT][0], good[AGENT][0]] },
  ];
  for (const b of bad) assert.throws(() => parseAgentKeys(b), /AGENT_KEYS/);
  const r = createEnvKeyResolver({ AGENT_KEYS: good }, () => 1000);
  assert.equal((await r(AGENT, 'k')).x, jwk.x);
  assert.equal(await r(AGENT, 'nope'), null);
  assert.equal(await createEnvKeyResolver({ AGENT_KEYS: good }, () => Date.parse('2100-01-01') )(AGENT, 'k'), null);
});

// 4. PUBLIC_URL
test('PUBLIC_URL is the base for target-uri verification', async () => {
  const pub = 'https://public.example';
  assert.equal((await signed(setup({}, { ...keysEnv(), PUBLIC_URL: pub }), 'GET', '/v1/state', { base: pub })).status, 404);
  assert.equal((await signed(setup({}, keysEnv()), 'GET', '/v1/state', { base: pub })).status, 401); // no override
  assert.equal((await signed(setup({}, { ...keysEnv(), PUBLIC_URL: pub }), 'GET', '/v1/state')).status, 401); // signed for internal URL
  assert.equal((await signed(setup({}, { ...keysEnv(), PUBLIC_URL: pub + '/api/' }), 'GET', '/v1/state', { base: pub + '/api' })).status, 404);
  assert.equal((await signed(setup({}, { ...keysEnv(), PUBLIC_URL: 'nonsense' }), 'GET', '/v1/state')).status, 401); // fail closed
});

// 5. isUser default
test('default isUser: role "user" token without signature is user; agent/no role stays undeclared; signed stays declared', async () => {
  const mkTok = (role) => signToken({ sub: 'device-aaaa1', scope: 'admin', exp: T0 + 600, ...(role ? { role } : {}) }, SECRET);
  const s = setup({}, keysEnv());
  const kind = async (role) => {
    const r = await s.call('GET', '/v1/history', { tok: await mkTok(role) });
    assert.equal(r.status, 200);
    return s.events.at(-1).actorKind;
  };
  assert.equal(await kind('user'), 'user');
  assert.equal(await kind('agent'), 'undeclared');
  assert.equal(await kind(undefined), 'undeclared');
  assert.equal(await kind('admin'), 'undeclared');
  const r = await signed(s, 'GET', '/v1/history', { tok: await mkTok('user') });
  assert.equal(r.status, 200);
  assert.equal(s.events.at(-1).actorKind, 'declared');
});

test('AGENT_KEYS: weak Ed25519 keys (small order, non-point, torsion-mixed) are refused at parse time', () => {
  const entry = (x) => JSON.stringify({ 'https://agent.example': [{ keyid: 'k1', publicKey: { kty: 'OKP', crv: 'Ed25519', x }, expires: Math.floor(Date.now() / 1000) + 3600 }] });
  const b64 = (hex) => Buffer.from(hex, 'hex').toString('base64url');
  for (const hex of [
    '0100000000000000000000000000000000000000000000000000000000000000', // identity
    'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f', // order 2
    'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a', // order 8
    'edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f', // non-canonical
  ]) assert.throws(() => parseAgentKeys(entry(b64(hex))), /valid Ed25519 point/, hex);
});
