// SPDX-License-Identifier: Apache-2.0
// Request-bound step-up: a passkey confirmation tied to ONE request digest, consumed once.
// All assertions are SYNTHETIC (see webauthn-fixture.js). Real authenticators/browsers are NOT exercised.
import test from 'node:test';
import assert from 'node:assert/strict';
import { setup } from './helpers.js';
import { createAuthenticator } from './webauthn-fixture.js';

const claims = (t) => JSON.parse(Buffer.from(t.split('.')[0], 'base64url').toString());
const userTok = (s, sub = 'device-aaaa1', scope = 'admin') => s.token(sub, scope, 600, 'user');
const post = (s, path, body, tok, headers = {}) => s.call('POST', path, { body, tok, su: false, headers });
const D1 = 'a'.repeat(64);
const D2 = 'b'.repeat(64);
const code = async (r) => (await r.clone().json()).error?.code;

async function ready() {
  const s = setup();
  const auth = createAuthenticator();
  const r = await post(s, '/v1/stepup/credential', { credentialId: auth.credentialId, publicKey: auth.publicKey }, await userTok(s));
  assert.equal(r.status, 201);
  return { s, auth };
}
/** challenge (optionally bound) -> assertion -> token */
async function mint(s, auth, action, bind, sub = 'device-aaaa1') {
  const tok = await userTok(s, sub);
  const c = await post(s, '/v1/stepup/challenge', bind === undefined ? { action } : { action, bind }, tok);
  assert.equal(c.status, 201, await c.clone().text());
  const cj = await c.json();
  assert.equal(cj.bind, bind);
  const v = await post(s, '/v1/stepup/verify', auth.assert(cj.challenge), tok);
  assert.equal(v.status, 200, await v.clone().text());
  const vj = await v.json();
  assert.equal(vj.bind, bind);
  return vj.token;
}
const consume = (s, token, body, sub = 'device-aaaa1') => userTok(s, sub).then((t) => post(s, '/v1/stepup/consume', body, t, token === undefined ? {} : { 'x-stepup-token': token }));

test('challenge: bind must be exactly 64 lowercase hex characters; extra or missing keys are refused', async () => {
  const { s } = await ready();
  const tok = await userTok(s);
  for (const bind of ['', 'A'.repeat(64), 'a'.repeat(63), 'a'.repeat(65), 'g'.repeat(64), 5, null, {}, ['a'.repeat(64)]]) {
    const r = await post(s, '/v1/stepup/challenge', { action: 'delete', bind }, tok);
    assert.equal(r.status, 422, JSON.stringify(bind));
  }
  assert.equal((await post(s, '/v1/stepup/challenge', { bind: D1 }, tok)).status, 422, 'bind without action');
  assert.equal((await post(s, '/v1/stepup/challenge', { action: 'delete', bind: D1, extra: 1 }, tok)).status, 422);
  assert.equal((await post(s, '/v1/stepup/challenge', { action: 'delete', bind: D1 }, tok)).status, 201);
});

test('a bound confirmation carries the bind claim and is consumed exactly once for exactly that request', async () => {
  const { s, auth } = await ready();
  const token = await mint(s, auth, 'delete', D1);
  const c = claims(token);
  assert.equal(c.stepup, true);
  assert.equal(c.act, 'delete');
  assert.equal(c.bind, D1);
  const ok = await consume(s, token, { action: 'delete', bind: D1 });
  assert.equal(ok.status, 200);
  assert.deepEqual(await ok.json(), { consumed: true, action: 'delete', bind: D1 });
  const again = await consume(s, token, { action: 'delete', bind: D1 });
  assert.equal(again.status, 401, 'single use');
  assert.equal(await code(again), 'stepup_failed');
  const ev = s.events.filter((e) => e.route === '/v1/stepup/consume');
  assert.equal(ev[0].stepupAction, 'delete');
});

test('a token for request X cannot be consumed for request Y, or for another action', async () => {
  const { s, auth } = await ready();
  const token = await mint(s, auth, 'delete', D1);
  assert.equal((await consume(s, token, { action: 'delete', bind: D2 })).status, 401, 'different digest');
  assert.equal((await consume(s, token, { action: 'export', bind: D1 })).status, 401, 'different action');
  assert.equal((await consume(s, token, { action: 'delete', bind: D1 })).status, 200, 'the right request still works (a failed attempt does not burn it)');
});

test('consume refuses: no token, garbage, an UNBOUND token, malformed bodies', async () => {
  const { s, auth } = await ready();
  const bound = await mint(s, auth, 'delete', D1);
  const unbound = await mint(s, auth, 'delete');
  assert.equal(claims(unbound).bind, undefined);
  for (const [tok, body] of [
    [undefined, { action: 'delete', bind: D1 }],
    ['garbage', { action: 'delete', bind: D1 }],
    ['a.b', { action: 'delete', bind: D1 }],
    [unbound, { action: 'delete', bind: D1 }],
    [bound, { action: 'delete' }],
    [bound, { bind: D1 }],
    [bound, { action: 'delete', bind: D1, extra: 1 }],
    [bound, { action: 'nope', bind: D1 }],
    [bound, { action: 'delete', bind: 'A'.repeat(64) }],
  ]) {
    const r = await consume(s, tok, body);
    assert.equal(r.status, 401, JSON.stringify(body) + ' ' + String(tok).slice(0, 12));
    assert.equal(await code(r), 'stepup_failed');
  }
});

test('a bound token can NEVER open an ordinary protected route (fail closed)', async () => {
  const { s, auth } = await ready();
  const fileId = 'F'.repeat(20);
  await s.call('PUT', `/v1/files/${fileId}`, { body: new Uint8Array(3) });
  const bound = await mint(s, auth, 'delete', D1);
  const bearer = await userTok(s);
  const r = await s.call('DELETE', `/v1/files/${fileId}`, { tok: bearer, su: false, headers: { 'x-stepup-token': bound } });
  assert.equal(r.status, 403);
  assert.equal(await code(r), 'stepup_required');
  // and an unbound token still works there, so ordinary flows are unchanged
  const unbound = await mint(s, auth, 'delete');
  assert.equal((await s.call('DELETE', `/v1/files/${fileId}`, { tok: bearer, su: false, headers: { 'x-stepup-token': unbound } })).status, 204);
});

test('a bound token is never a bearer token', async () => {
  const { s, auth } = await ready();
  const bound = await mint(s, auth, 'delete', D1);
  assert.equal((await s.call('GET', '/v1/history', { tok: bound })).status, 401);
});

test('a token minted for one device cannot be consumed from another', async () => {
  const { s, auth } = await ready();
  const token = await mint(s, auth, 'delete', D1);
  const r = await consume(s, token, { action: 'delete', bind: D1 }, 'device-bbbb2');
  assert.equal(r.status, 401);
  assert.equal((await consume(s, token, { action: 'delete', bind: D1 })).status, 200);
});

test('a bound token expires with the 5 minute step-up lifetime', async () => {
  const { s, auth } = await ready();
  const token = await mint(s, auth, 'delete', D1);
  s.clock.t += 301 * 1000;
  assert.equal((await consume(s, token, { action: 'delete', bind: D1 })).status, 401);
});

test('consume is human only: an agent-role bearer is refused before anything is checked', async () => {
  const { s, auth } = await ready();
  const token = await mint(s, auth, 'delete', D1);
  const agent = await s.token('device-aaaa1', 'admin', 600, 'agent');
  const r = await post(s, '/v1/stepup/consume', { action: 'delete', bind: D1 }, agent, { 'x-stepup-token': token });
  assert.equal(r.status, 403);
  assert.equal(await code(r), 'human_required');
});

test('the same digest can be confirmed again later with a fresh passkey gesture (each confirmation is its own token)', async () => {
  const { s, auth } = await ready();
  const t1 = await mint(s, auth, 'export', D1);
  assert.equal((await consume(s, t1, { action: 'export', bind: D1 })).status, 200);
  const t2 = await mint(s, auth, 'export', D1);
  assert.notEqual(t1, t2);
  assert.equal((await consume(s, t2, { action: 'export', bind: D1 })).status, 200);
});

test('every bound token carries its own random id, so two confirmations in the same second are distinct', async () => {
  const { s, auth } = await ready();
  const a = await mint(s, auth, 'delete', D1);
  const b = await mint(s, auth, 'delete', D1);
  assert.notEqual(claims(a).jti, claims(b).jti);
  assert.match(claims(a).jti, /^[A-Za-z0-9_-]{16,43}$/);
  assert.equal(claims(await mint(s, auth, 'delete')).jti, undefined, 'unbound tokens are unchanged');
  assert.equal((await consume(s, a, { action: 'delete', bind: D1 })).status, 200);
  assert.equal((await consume(s, b, { action: 'delete', bind: D1 })).status, 200);
});
