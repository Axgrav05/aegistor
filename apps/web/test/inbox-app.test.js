// End to end: real Worker handler + real app + a signed agent that only ever talks to the server (option E).
// SYNTHETIC assertions only. Real browsers/authenticators/agents are NOT exercised.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createApp } from '../src/app.js';
import { signRequest } from '../../../packages/agent-identity/src/index.js';
import { sealProposal } from '../../../packages/inbox/src/index.js';
import { createHandler } from '../../worker/src/index.js';
import { createMemoryStorage } from '../../worker/src/storage.js';
import { signToken } from '../../worker/src/auth.js';
import { createAuthenticator } from '../../worker/test/webauthn-fixture.js';
import { memStorage, fakeTimers } from './helpers.js';

const WORKER = 'https://aegistor.test';
const SECRET = 'x'.repeat(40);
const AGENT_ORIGIN = 'https://agent.example';
const b64u = (u8) => Buffer.from(u8).toString('base64url');
const ab = (buf) => new Uint8Array(buf).buffer;
const exp = () => Math.floor(Date.now() / 1000) + 600;

function credentials() {
  const auth = createAuthenticator();
  return {
    create: async () => ({ rawId: ab(Buffer.from(auth.credentialId, 'base64url')), response: { getPublicKey: () => ab(Buffer.from(auth.publicKey, 'base64url')), getPublicKeyAlgorithm: () => -7 } }),
    get: async (o) => { const a = auth.assert(b64u(o.publicKey.challenge)); return { rawId: ab(Buffer.from(a.credentialId, 'base64url')), response: { clientDataJSON: ab(Buffer.from(a.clientDataJSON, 'base64url')), authenticatorData: ab(Buffer.from(a.authenticatorData, 'base64url')), signature: ab(Buffer.from(a.signature, 'base64url')) } }; },
  };
}

async function rig(template = 'log_expenses') {
  const wstore = createMemoryStorage();
  const kp = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
  const jwk = await crypto.subtle.exportKey('jwk', kp.publicKey);
  const handle = createHandler({ storage: () => wstore });
  let env = { TOKEN_SECRET: SECRET };
  const flags = { failPut: false };
  const fetchFn = async (u, i) => (flags.failPut && i && i.method === 'PUT' && u.endsWith('/v1/state') ? new Response(null, { status: 503 }) : handle(new Request(u, i), env));
  const timers = fakeTimers();
  const app = createApp({ storage: memStorage(), credentials: credentials(), fetchFn, workerOrigin: WORKER, rpId: 'aegistor.test', setTimer: timers.setTimer, clearTimer: timers.clearTimer, sleep: async () => {} });
  app.setToken(await signToken({ sub: 'device-web01', scope: 'admin', role: 'user', exp: exp() }, SECRET));
  await app.init();
  const ob = await app.beginOnboarding({});
  await ob.confirm(ob.recoveryKey.take());
  await app.enableStepUp();

  const info = await app.enableAgentInbox();
  const { agent } = await app.connectAgent({ label: 'Logger', publicKey: { kty: 'OKP', crv: 'Ed25519', x: jwk.x }, template, expiresAt: new Date(Date.now() + 30 * 86400000).toISOString(), signatureAgent: AGENT_ORIGIN });
  env = { TOKEN_SECRET: SECRET, AGENT_KEYS: JSON.stringify(app.agentKeys()) };

  let n = 0;
  const agentSend = async (args = {}) => {
    const sealed = await sealProposal({ recipientPublicJwk: info.publicJwk, proposal: { id: `prop-${String(++n).padStart(8, '0')}`, tool: 'add_expense', args: { id: 'x1', date: '2026-12-03', amount_cents: 450, category: 'food', merchant: 'Cafe', ...args } }, agent: { privateKey: kp.privateKey, keyid: agent.keyid } });
    const sig = await signRequest({ method: 'POST', url: WORKER + '/v1/inbox', headers: {} }, { privateKey: kp.privateKey, keyid: agent.keyid, signatureAgent: AGENT_ORIGIN, body: sealed });
    const tok = await signToken({ sub: 'device-agent01', scope: 'ro', role: 'agent', exp: exp() }, SECRET);
    return handle(new Request(WORKER + '/v1/inbox', { method: 'POST', headers: { ...sig, authorization: `Bearer ${tok}` }, body: sealed }), env);
  };
  return { app, wstore, flags, agentSend, info, agent, kp, handle, getEnv: () => env };
}

test('the agent talks only to the server; the app opens, applies policy, saves, then clears the server queue', async () => {
  const r = await rig();
  assert.equal((await r.agentSend()).status, 201);
  assert.equal((await r.wstore.list('inbox/')).length, 1);
  const stored = await r.wstore.get((await r.wstore.list('inbox/'))[0].key);
  assert.ok(!String(stored.value).includes('Cafe'), 'server holds ciphertext only');

  const out = await r.app.processInbox();
  assert.equal(out.accepted, 1);
  assert.equal(out.pending, 0);
  assert.equal(r.app.list().length, 1);
  assert.equal(r.app.list()[0].description, 'Cafe');
  assert.equal((await r.wstore.list('inbox/')).length, 0, 'finished items are removed from the server');
});

test('a policy-denied proposal is not added, is reported, and is cleared', async () => {
  const r = await rig('read_only');
  assert.equal((await r.agentSend()).status, 201);
  const out = await r.app.processInbox();
  assert.equal(out.accepted, 0);
  assert.match(out.rejected[0].reason, /^policy:/);
  assert.equal(r.app.list().length, 0);
  assert.equal((await r.wstore.list('inbox/')).length, 0);
});

test('revoking the agent in the app stops its queued proposals even though the server still trusts its key', async () => {
  const r = await rig();
  assert.equal((await r.agentSend()).status, 201);
  await r.app.revokeAgent(r.agent.agentId);
  assert.equal((await r.agentSend({ id: 'x2' })).status, 201, 'the Worker static allowlist still accepts it until redeployed (documented)');
  const out = await r.app.processInbox();
  assert.equal(out.accepted, 0);
  assert.equal(r.app.list().length, 0);
  assert.equal(out.rejected.every((x) => x.reason === 'unknown_agent'), true);
});

test('if the vault change is not acknowledged by the server, nothing is removed from the queue (no lost proposals)', async () => {
  const r = await rig();
  await r.agentSend();
  r.flags.failPut = true;
  const first = await r.app.processInbox();
  assert.equal(first.pending, 1);
  assert.equal((await r.wstore.list('inbox/')).length, 1, 'the proposal is still queued');
  r.flags.failPut = false;
  await r.app.sync();
  const out = await r.app.processInbox();
  assert.equal(out.accepted, 0, 'already applied once; the replay memory makes this a no-op');
  assert.equal(r.app.list().length, 1);
  assert.equal((await r.wstore.list('inbox/')).length, 0, 'now cleared');
});

test('processing twice adds the expense once', async () => {
  const r = await rig();
  await r.agentSend();
  await r.app.processInbox();
  const again = await r.app.processInbox();
  assert.equal(again.accepted, 0);
  assert.equal(r.app.list().length, 1);
});
