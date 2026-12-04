// SYNTHETIC assertions only (a P-256 key pair built in the test). No real browser or authenticator is exercised.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createApp } from '../src/app.js';
import { buildAssertionOptions, parseStoredIds, requestStepUp, StepUpError, STEPUP_IDS_KEY, stepUpMessage } from '../src/stepup.js';
import { createHandler } from '../../worker/src/index.js';
import { createMemoryStorage } from '../../worker/src/storage.js';
import { signToken } from '../../worker/src/auth.js';
import { createAuthenticator } from '../../worker/test/webauthn-fixture.js';
import { memStorage, mockCredentials, fakeTimers } from './helpers.js';

const WORKER = 'https://aegistor.test';
const SECRET = 'x'.repeat(40);
const b64u = (u8) => Buffer.from(u8).toString('base64url');
const ab = (buf) => new Uint8Array(buf).buffer;
const bearer = (role = 'user', scope = 'admin') => signToken({ sub: 'device-web01', scope, ...(role ? { role } : {}), exp: Math.floor(Date.now() / 1000) + 600 }, SECRET);

/** Credentials double: create() makes a dedicated ES256 passkey, get() answers with a synthetic assertion. */
function stepupCredentials() {
  const auth = createAuthenticator();
  const calls = { get: [], create: [] };
  let tamper = null;
  let cancel = false;
  return {
    auth, calls,
    set tamper(v) { tamper = v; }, set cancel(v) { cancel = v; },
    async create(o) {
      calls.create.push(o);
      return { rawId: ab(Buffer.from(auth.credentialId, 'base64url')), response: { getPublicKey: () => ab(Buffer.from(auth.publicKey, 'base64url')), getPublicKeyAlgorithm: () => -7 } };
    },
    async get(o) {
      calls.get.push(o);
      if (cancel) throw new Error('NotAllowedError');
      assert.equal(o.publicKey.userVerification, 'required');
      assert.equal(o.publicKey.rpId, 'aegistor.test');
      assert.equal(o.publicKey.challenge.byteLength, 32);
      const a = auth.assert(b64u(o.publicKey.challenge), tamper ? { tamper } : {});
      return { rawId: ab(Buffer.from(a.credentialId, 'base64url')), response: { clientDataJSON: ab(Buffer.from(a.clientDataJSON, 'base64url')), authenticatorData: ab(Buffer.from(a.authenticatorData, 'base64url')), signature: ab(Buffer.from(a.signature, 'base64url')) } };
    },
  };
}

async function rig({ role = 'user', credentials = stepupCredentials(), storage = memStorage() } = {}) {
  const wstore = createMemoryStorage();
  const handle = createHandler({ storage: () => wstore });
  const env = { TOKEN_SECRET: SECRET };
  const fetchFn = (url, init) => handle(new Request(url, init), env);
  const timers = fakeTimers();
  const app = createApp({ storage, credentials, fetchFn, workerOrigin: WORKER, rpId: 'aegistor.test', setTimer: timers.setTimer, clearTimer: timers.clearTimer, sleep: async () => {} });
  const tok = await bearer(role);
  app.setToken(tok);
  await app.init();
  const ob = await app.beginOnboarding({});
  await ob.confirm(ob.recoveryKey.take());
  return { app, wstore, handle, env, credentials, tok, fetchFn, storage, timers };
}

test('enableStepUp registers only the PUBLIC key; stepUp then mints a token that unlocks a protected route', async () => {
  const r = await rig();
  assert.equal(r.app.stepUpEnabled, false);
  await assert.rejects(() => r.app.stepUp('delete'), { code: 'NOT_ENROLLED' });
  await r.app.enableStepUp();
  assert.equal(r.app.stepUpEnabled, true);
  assert.deepEqual(JSON.parse(r.storage.m.get(STEPUP_IDS_KEY)), [r.credentials.auth.credentialId]);
  assert.equal((await r.wstore.list('stepup/cred/')).length, 1);
  assert.equal(r.credentials.calls.create[0].publicKey.authenticatorSelection.userVerification, 'required');
  assert.deepEqual(r.credentials.calls.create[0].publicKey.pubKeyCredParams, [{ type: 'public-key', alg: -7 }]);

  const su = await r.app.stepUp('delete');
  assert.equal(su.action, 'delete');
  assert.equal(r.credentials.calls.get.length, 1);
  assert.deepEqual(r.credentials.calls.get[0].publicKey.allowCredentials.map((c) => b64u(c.id)), [r.credentials.auth.credentialId]);
  // the step-up token is NOT stored anywhere persistent
  assert.ok(![...r.storage.m.values()].some((v) => v.includes(su.token)));

  // a protected route works with app.sensitiveRequest, and not without the header
  const id = 'F'.repeat(20);
  assert.equal((await r.handle(new Request(`${WORKER}/v1/files/${id}`, { method: 'DELETE', headers: { authorization: `Bearer ${r.tok}` } }), r.env)).status, 403);
  const res = await r.app.sensitiveRequest('DELETE', `/v1/files/${id}`, 'delete');
  assert.equal(res.status, 404, 'passed step-up enforcement (file just does not exist)');
  assert.equal(r.credentials.calls.get.length, 1, 'cached confirmation reused');
  // a different action needs its own confirmation
  await r.app.stepUp('export');
  assert.equal(r.credentials.calls.get.length, 2);
  await r.app.stepUp('export', { fresh: true });
  assert.equal(r.credentials.calls.get.length, 3);
});

test('lock and forget drop cached step-up tokens', async () => {
  const r = await rig();
  await r.app.enableStepUp();
  await r.app.stepUp('delete');
  const gets = r.credentials.calls.get.length;
  r.app.lock();
  await assert.rejects(() => r.app.stepUp('delete'), { code: 'LOCKED' });
  assert.equal(r.credentials.calls.get.length, gets);
  // forget() also clears the cache and the bearer token
  const r2 = await rig();
  await r2.app.enableStepUp();
  await r2.app.stepUp('delete');
  r2.app.forget();
  assert.equal(r2.app.hasToken, false);
});

test('cancelled prompt and rejected assertion map to distinct states; the bearer token survives both', async () => {
  const r = await rig();
  await r.app.enableStepUp();
  r.credentials.cancel = true;
  await assert.rejects(() => r.app.stepUp('delete'), { code: 'CANCELLED' });
  r.credentials.cancel = false;
  r.credentials.tamper = 'sig';
  await assert.rejects(() => r.app.stepUp('delete'), { code: 'DENIED' });
  assert.equal(r.app.hasToken, true, 'a failed step-up must not look like a dead bearer token');
  r.credentials.tamper = null;
  assert.equal((await r.app.stepUp('delete')).action, 'delete');
  for (const c of ['CANCELLED', 'DENIED', 'NOT_ENROLLED', 'NETWORK', 'NOT_ALLOWED']) assert.ok(stepUpMessage({ code: c }).length > 10);
});

test('an agent-role token cannot obtain step-up through the app either', async () => {
  const r = await rig({ role: null });
  const c = r.credentials;
  await assert.rejects(() => r.app.enableStepUp(), { code: 'NOT_ADMIN' });
  await assert.rejects(() => requestStepUp({ fetchFn: r.fetchFn, workerOrigin: WORKER, token: r.tok, credentials: c, rpId: 'aegistor.test', action: 'delete', credentialIds: [c.auth.credentialId] }), { code: 'NOT_ALLOWED' });
});

test('onboarding registers the passkey public key for step-up when the browser exposes it', async () => {
  const base = mockCredentials();
  const auth = createAuthenticator();
  const credentials = {
    ...base, get: base.get.bind(base),
    async create(o) {
      const c = await base.create(o);
      c.response.getPublicKey = () => ab(Buffer.from(auth.publicKey, 'base64url'));
      c.response.getPublicKeyAlgorithm = () => -7;
      return c;
    },
  };
  const wstore = createMemoryStorage();
  const handle = createHandler({ storage: () => wstore });
  const env = { TOKEN_SECRET: SECRET };
  const storage = memStorage();
  const timers = fakeTimers();
  const app = createApp({ storage, credentials, fetchFn: (u, i) => handle(new Request(u, i), env), workerOrigin: WORKER, rpId: 'aegistor.test', setTimer: timers.setTimer, clearTimer: timers.clearTimer, sleep: async () => {} });
  app.setToken(await bearer());
  await app.init();
  const ob = await app.beginOnboarding({ passkey: true });
  assert.equal(ob.passkey.enrolled, true);
  await ob.confirm(ob.recoveryKey.take());
  assert.equal(app.stepUpEnabled, true);
  assert.equal((await wstore.list('stepup/cred/')).length, 1);
});

test('not connected to a worker: step-up is NOT_CONFIGURED', async () => {
  const timers = fakeTimers();
  const app = createApp({ storage: memStorage(), credentials: mockCredentials(), rpId: 'aegistor.test', setTimer: timers.setTimer, clearTimer: timers.clearTimer, sleep: async () => {} });
  await app.init();
  const ob = await app.beginOnboarding({});
  await ob.confirm(ob.recoveryKey.take());
  await assert.rejects(() => app.stepUp('delete'), { code: 'NOT_CONFIGURED' });
});

test('buildAssertionOptions always requires user verification and validates inputs', () => {
  const ch = 'A'.repeat(43);
  const o = buildAssertionOptions({ challenge: ch, rpId: 'aegistor.test', credentialIds: [b64u(new Uint8Array(16).fill(7))] });
  assert.equal(o.publicKey.userVerification, 'required');
  assert.equal(o.publicKey.allowCredentials.length, 1);
  for (const bad of [{ challenge: 'short' }, { challenge: ch, rpId: '' }, { challenge: ch, credentialIds: [] }, { challenge: ch, credentialIds: ['!!'] }, { challenge: ch, credentialIds: Array(21).fill('AAAAAAAAAAAAAAAAAAAAAA') }]) {
    assert.throws(() => buildAssertionOptions({ rpId: 'a.b', credentialIds: ['AAAAAAAAAAAAAAAAAAAAAA'], ...bad }), StepUpError);
  }
  assert.deepEqual(parseStoredIds('not json'), []);
  assert.deepEqual(parseStoredIds(JSON.stringify(['AAAAAAAAAAAAAAAAAAAAAA', '!!', 5])), ['AAAAAAAAAAAAAAAAAAAAAA']);
});

test('unknown actions are refused client-side', async () => {
  await assert.rejects(() => requestStepUp({ fetchFn: async () => { throw new Error('no'); }, workerOrigin: WORKER, token: 'a.b', credentials: { get() {} }, rpId: 'x.y', action: 'nuke' }), { code: 'BAD_ACTION' });
});
