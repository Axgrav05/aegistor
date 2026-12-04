// SYNTHETIC assertions and keys only. No real browser or authenticator is exercised.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createApp } from '../src/app.js';
import { createHandler } from '../../worker/src/index.js';
import { createMemoryStorage } from '../../worker/src/storage.js';
import { signToken } from '../../worker/src/auth.js';
import { parseAgentKeys } from '../../worker/src/keys.js';
import { createAuthenticator } from '../../worker/test/webauthn-fixture.js';
import { memStorage, fakeTimers } from './helpers.js';

const WORKER = 'https://aegistor.test';
const SECRET = 'x'.repeat(40);
const b64u = (u8) => Buffer.from(u8).toString('base64url');
const ab = (buf) => new Uint8Array(buf).buffer;
const bearer = () => signToken({ sub: 'device-web01', scope: 'admin', role: 'user', exp: Math.floor(Date.now() / 1000) + 600 }, SECRET);
const IN30 = () => new Date(Date.now() + 30 * 86400000).toISOString();

function stepupCredentials() {
  const auth = createAuthenticator();
  const calls = { get: 0 };
  let cancel = false; let tamper = null;
  return {
    auth, calls, set cancel(v) { cancel = v; }, set tamper(v) { tamper = v; },
    async create() { return { rawId: ab(Buffer.from(auth.credentialId, 'base64url')), response: { getPublicKey: () => ab(Buffer.from(auth.publicKey, 'base64url')), getPublicKeyAlgorithm: () => -7 } }; },
    async get(o) {
      calls.get++;
      if (cancel) throw new Error('NotAllowedError');
      const a = auth.assert(b64u(o.publicKey.challenge), tamper ? { tamper } : {});
      return { rawId: ab(Buffer.from(a.credentialId, 'base64url')), response: { clientDataJSON: ab(Buffer.from(a.clientDataJSON, 'base64url')), authenticatorData: ab(Buffer.from(a.authenticatorData, 'base64url')), signature: ab(Buffer.from(a.signature, 'base64url')) } };
    },
  };
}

async function rig({ enroll = true } = {}) {
  const wstore = createMemoryStorage();
  const handle = createHandler({ storage: () => wstore });
  const env = { TOKEN_SECRET: SECRET };
  const credentials = stepupCredentials();
  const timers = fakeTimers();
  const app = createApp({ storage: memStorage(), credentials, fetchFn: (u, i) => handle(new Request(u, i), env), workerOrigin: WORKER, rpId: 'aegistor.test', setTimer: timers.setTimer, clearTimer: timers.clearTimer, sleep: async () => {} });
  const tok = await bearer();
  app.setToken(tok);
  await app.init();
  const ob = await app.beginOnboarding({});
  const recoveryKey = ob.recoveryKey.take();
  await ob.confirm(recoveryKey);
  if (enroll) await app.enableStepUp();
  return { app, credentials, handle, env, tok, recoveryKey };
}
async function agentInput(o = {}) {
  const { publicKey } = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
  const j = await crypto.subtle.exportKey('jwk', publicKey);
  return { label: 'Claude desktop', publicKey: { kty: j.kty, crv: j.crv, x: j.x }, template: 'log_expenses', expiresAt: IN30(), ...o };
}

test('connecting an agent needs a step-up passkey: not enrolled -> refused and nothing stored', async () => {
  const r = await rig({ enroll: false });
  await assert.rejects(async () => r.app.connectAgent(await agentInput()), { code: 'NOT_ENROLLED' });
  assert.deepEqual(r.app.agents(), []);
});

test('cancelled or forged confirmation stores nothing', async () => {
  const r = await rig();
  r.credentials.cancel = true;
  await assert.rejects(async () => r.app.connectAgent(await agentInput()), { code: 'CANCELLED' });
  r.credentials.cancel = false;
  r.credentials.tamper = 'sig';
  await assert.rejects(async () => r.app.connectAgent(await agentInput()), { code: 'DENIED' });
  assert.deepEqual(r.app.agents(), []);
});

test('connect succeeds after a fresh confirmation; EVERY connect asks again (no cached confirmation)', async () => {
  const r = await rig();
  const before = r.credentials.calls.get;
  const a = await r.app.connectAgent(await agentInput({ label: 'one' }));
  assert.equal(a.agent.revokedAt, null);
  assert.equal(r.credentials.calls.get, before + 1);
  await r.app.connectAgent(await agentInput({ label: 'two' }));
  assert.equal(r.credentials.calls.get, before + 2, 'second connect required its own passkey confirmation');
  assert.deepEqual(r.app.agents().map((x) => x.label).sort(), ['one', 'two']);
  assert.ok(r.app.agents().every((x) => x.status === 'active'));
});

test('invalid input is rejected after confirmation and stores nothing', async () => {
  const r = await rig();
  await assert.rejects(async () => r.app.connectAgent(await agentInput({ template: 'custom', scopes: ['write:delete'] })), { code: 'INVALID' });
  await assert.rejects(async () => r.app.connectAgent(await agentInput({ expiresAt: undefined })), { code: 'INVALID' });
  await assert.rejects(async () => r.app.connectAgent(await agentInput({ publicKey: { kty: 'OKP', crv: 'Ed25519', x: 'A'.repeat(43), d: 'secret' } })), { code: 'BAD_KEY' });
  assert.deepEqual(r.app.agents(), []);
});

test('revoke needs no step-up, is immediate, and survives lock and unlock', async () => {
  const r = await rig();
  const { agent } = await r.app.connectAgent(await agentInput());
  const gets = r.credentials.calls.get;
  await r.app.revokeAgent(agent.agentId);
  assert.equal(r.credentials.calls.get, gets, 'revoke asked for no passkey');
  assert.equal(r.app.agents()[0].status, 'revoked');
  r.app.lock();
  assert.throws(() => r.app.agents(), { code: 'LOCKED' });
  await r.app.unlock({ recoveryKey: r.recoveryKey });
  assert.equal(r.app.agents()[0].status, 'revoked');
  await assert.rejects(async () => r.app.revokeAgent('ghost'), { code: 'NOT_FOUND' });
});

test('locked app refuses every agent operation', async () => {
  const r = await rig();
  r.app.lock();
  await assert.rejects(async () => r.app.connectAgent(await agentInput()), { code: 'LOCKED' });
  await assert.rejects(async () => r.app.revokeAgent('x'), { code: 'LOCKED' });
  assert.throws(() => r.app.agentKeys(), { code: 'LOCKED' });
});

test('the server only ever sees ciphertext: no label, key or policy appears in what it stores', async () => {
  const r = await rig();
  const input = await agentInput({ label: 'Very Secret Agent Name', signatureAgent: 'https://secret-agent.example' });
  await r.app.connectAgent(input);
  const res = await r.handle(new Request(`${WORKER}/v1/state`, { headers: { authorization: `Bearer ${r.tok}` } }), r.env);
  assert.equal(res.status, 200);
  const raw = await res.text();
  for (const needle of ['Very Secret', 'secret-agent.example', input.publicKey.x, 'read:expenses', 'write:append', 'agentId']) assert.ok(!raw.includes(needle), needle);
});

test('agentKeys() is the Worker AGENT_KEYS format and reflects revocation', async () => {
  const r = await rig();
  const a = (await r.app.connectAgent(await agentInput({ label: 'remote', signatureAgent: 'https://agent.example' }))).agent;
  await r.app.connectAgent(await agentInput({ label: 'local only' }));
  const keys = r.app.agentKeys();
  assert.deepEqual(Object.keys(keys), ['https://agent.example']);
  assert.equal(parseAgentKeys(JSON.stringify(keys)).size, 1);
  await r.app.revokeAgent(a.agentId);
  assert.deepEqual(r.app.agentKeys(), {});
});
