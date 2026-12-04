// A second device with no trust anchor must not silently trust whatever vault the server shows it.
// SYNTHETIC data and assertions only.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createApp, RECORD_KEY, FIRST_SYNC_KEY } from '../src/app.js';
import { policyFromVault } from '../src/bridge-adapters.js';
import { createHandler } from '../../worker/src/index.js';
import { createMemoryStorage } from '../../worker/src/storage.js';
import { signToken } from '../../worker/src/auth.js';
import { createAuthenticator } from '../../worker/test/webauthn-fixture.js';
import { memStorage, fakeTimers } from './helpers.js';

const WORKER = 'https://aegistor.test';
const SECRET = 'x'.repeat(40);
const b64u = (u8) => Buffer.from(u8).toString('base64url');
const ab = (buf) => new Uint8Array(buf).buffer;
const bearer = () => signToken({ sub: 'device-web01', scope: 'admin', role: 'user', exp: Math.floor(Date.now() / 1000) + 600 }, SECRET);

function stepupCredentials() {
  const auth = createAuthenticator();
  return {
    auth,
    async create() { return { rawId: ab(Buffer.from(auth.credentialId, 'base64url')), response: { getPublicKey: () => ab(Buffer.from(auth.publicKey, 'base64url')), getPublicKeyAlgorithm: () => -7 } }; },
    async get(o) {
      const a = auth.assert(b64u(o.publicKey.challenge));
      return { rawId: ab(Buffer.from(a.credentialId, 'base64url')), response: { clientDataJSON: ab(Buffer.from(a.clientDataJSON, 'base64url')), authenticatorData: ab(Buffer.from(a.authenticatorData, 'base64url')), signature: ab(Buffer.from(a.signature, 'base64url')) } };
    },
  };
}

/** One shared server; each device gets its own storage (and therefore its own trust anchor). */
function world() {
  const wstore = createMemoryStorage();
  const handle = createHandler({ storage: () => wstore });
  const env = { TOKEN_SECRET: SECRET };
  const mkApp = async (storage, credentials = stepupCredentials()) => {
    const timers = fakeTimers();
    const app = createApp({ storage, credentials, fetchFn: (u, i) => handle(new Request(u, i), env), workerOrigin: WORKER, rpId: 'aegistor.test', setTimer: timers.setTimer, clearTimer: timers.clearTimer, sleep: async () => {} });
    app.setToken(await bearer());
    await app.init();
    return app;
  };
  return { wstore, handle, env, mkApp };
}
async function agentInput() {
  const { publicKey } = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
  const j = await crypto.subtle.exportKey('jwk', publicKey);
  return { label: 'Laptop agent', publicKey: { kty: j.kty, crv: j.crv, x: j.x }, template: 'read_only', expiresAt: new Date(Date.now() + 30 * 86400000).toISOString() };
}

async function deviceA(w) {
  const storage = memStorage();
  const app = await w.mkApp(storage);
  const ob = await app.beginOnboarding({});
  const recoveryKey = ob.recoveryKey.take();
  await ob.confirm(recoveryKey);
  await app.enableStepUp();
  const { agent } = await app.connectAgent(await agentInput());
  return { app, storage, recoveryKey, agent };
}
async function deviceB(w, a) {
  const storage = memStorage();
  await storage.setItem(RECORD_KEY, a.storage.m.get(RECORD_KEY)); // the wrapped-key record travels with the user; the TRUST ANCHOR does not
  const app = await w.mkApp(storage);
  await app.unlock({ recoveryKey: a.recoveryKey });
  return { app, storage };
}

test('a brand-new vault on an empty server is not flagged', async () => {
  const w = world();
  const a = await deviceA(w);
  assert.equal(a.app.firstSyncPending, false);
  a.app.lock();
  await a.app.unlock({ recoveryKey: a.recoveryKey });
  assert.equal(a.app.firstSyncPending, false);
});

test('a second device with no trust anchor is flagged on first contact; agent grants and the server key list are refused', async () => {
  const w = world();
  const a = await deviceA(w);
  const b = await deviceB(w, a);
  assert.equal(b.app.firstSyncPending, true);
  assert.equal(b.storage.m.get(FIRST_SYNC_KEY), '1');
  assert.equal(b.app.agents().length, 1, 'the list is visible (read only) so the user can compare it');
  await assert.rejects(async () => b.app.connectAgent(await agentInput()), { code: 'FIRST_SYNC_UNVERIFIED' });
  assert.throws(() => b.app.agentKeys(), { code: 'FIRST_SYNC_UNVERIFIED' });
  await assert.rejects(() => b.app.enableAgentInbox(), { code: 'FIRST_SYNC_UNVERIFIED' });
  await assert.rejects(() => b.app.processInbox(), { code: 'FIRST_SYNC_UNVERIFIED' });
  // revoking only tightens access, so it is allowed even while unverified
  await b.app.revokeAgent(a.agent.agentId);
  assert.equal(b.app.agents()[0].status, 'revoked');
});

test('locking and unlocking does NOT clear the warning; only an explicit accept does, and that persists', async () => {
  const w = world();
  const a = await deviceA(w);
  const b = await deviceB(w, a);
  b.app.lock();
  await b.app.unlock({ recoveryKey: a.recoveryKey });
  assert.equal(b.app.firstSyncPending, true, 'a stale-copy warning must survive a lock/unlock');
  await b.app.acceptFirstSync();
  assert.equal(b.app.firstSyncPending, false);
  assert.equal(b.storage.m.has(FIRST_SYNC_KEY), false);
  b.app.lock();
  await b.app.unlock({ recoveryKey: a.recoveryKey });
  assert.equal(b.app.firstSyncPending, false);
  assert.doesNotThrow(() => b.app.agentKeys());
});

test('the original device (which holds the anchor) is never flagged', async () => {
  const w = world();
  const a = await deviceA(w);
  await deviceB(w, a);
  a.app.lock();
  await a.app.unlock({ recoveryKey: a.recoveryKey });
  assert.equal(a.app.firstSyncPending, false);
});

test('accepting requires an unlocked app', async () => {
  const w = world();
  const a = await deviceA(w);
  const b = await deviceB(w, a);
  b.app.lock();
  await assert.rejects(() => b.app.acceptFirstSync(), { code: 'LOCKED' });
  assert.equal(b.storage.m.get(FIRST_SYNC_KEY), '1');
});

test('bridge adapter: while the first sync is unverified, every agent call is denied', () => {
  let trusted = false;
  const state = { agents: [] };
  const p = policyFromVault({ getState: () => state, agentId: 'a', trusted: () => trusted });
  const d = p.evaluate({ tool: 'list_expenses', scope: 'read:expenses' }, { writesThisHour: 0, writesTotal: 0 });
  assert.equal(d.decision, 'deny');
  assert.equal(d.ruleId, 'state-unverified');
  trusted = true;
  assert.equal(p.evaluate({ tool: 'list_expenses', scope: 'read:expenses' }, { writesThisHour: 0, writesTotal: 0 }).ruleId, 'agent-unknown', 'once trusted it falls through to the normal checks');
});
