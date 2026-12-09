// The agent link host over the REAL app (worker + vault + agent records) and the REAL bridge and approval queue.
// The WebSocket itself is faked here (the transport has its own tests in packages/bridge-link). Synthetic keys only.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createApp } from '../src/app.js';
import { createHandler } from '../../worker/src/index.js';
import { createMemoryStorage } from '../../worker/src/storage.js';
import { signToken } from '../../worker/src/auth.js';
import { createAuthenticator } from '../../worker/test/webauthn-fixture.js';
import { createApprovals } from '../src/approvals.js';
import { createLinkHost, LinkError } from '../src/link.js';
import { generatePairingSecret } from '../../../packages/bridge-link/src/session.js';
import { memStorage, fakeTimers } from './helpers.js';

const WORKER = 'https://aegistor.test';
const SECRET = 'x'.repeat(40);
const b64u = (u8) => Buffer.from(u8).toString('base64url');
const ab = (buf) => new Uint8Array(buf).buffer;
const IN30 = () => new Date(Date.now() + 30 * 86400000).toISOString();

function stepupCredentials() {
  const auth = createAuthenticator();
  return {
    async create() { return { rawId: ab(Buffer.from(auth.credentialId, 'base64url')), response: { getPublicKey: () => ab(Buffer.from(auth.publicKey, 'base64url')), getPublicKeyAlgorithm: () => -7 } }; },
    async get(o) {
      const a = auth.assert(b64u(o.publicKey.challenge));
      return { rawId: ab(Buffer.from(a.credentialId, 'base64url')), response: { clientDataJSON: ab(Buffer.from(a.clientDataJSON, 'base64url')), authenticatorData: ab(Buffer.from(a.authenticatorData, 'base64url')), signature: ab(Buffer.from(a.signature, 'base64url')) } };
    },
  };
}

async function rig(template = 'log_expenses') {
  const wstore = createMemoryStorage();
  const handle = createHandler({ storage: () => wstore });
  const env = { TOKEN_SECRET: SECRET };
  const timers = fakeTimers();
  const app = createApp({ storage: memStorage(), credentials: stepupCredentials(), fetchFn: (u, i) => handle(new Request(u, i), env), workerOrigin: WORKER, rpId: 'aegistor.test', setTimer: timers.setTimer, clearTimer: timers.clearTimer, sleep: async () => {} });
  app.setToken(await signToken({ sub: 'device-web01', scope: 'admin', role: 'user', exp: Math.floor(Date.now() / 1000) + 600 }, SECRET));
  await app.init();
  const ob = await app.beginOnboarding({});
  await ob.confirm(ob.recoveryKey.take());
  await app.enableStepUp();
  const { publicKey } = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
  const j = await crypto.subtle.exportKey('jwk', publicKey);
  const { agent } = await app.connectAgent({ label: 'Helper', publicKey: { kty: j.kty, crv: j.crv, x: j.x }, template, expiresAt: IN30() });
  await app.add({ id: 'e1', date: '2026-12-01', description: 'Cafe', amountCents: 450, category: 'food' });
  const approvals = createApprovals({ timeoutMs: 5000 });
  const statuses = [];
  const taps = [];
  const connect = (opts) => {
    let closed = false;
    const tap = { opts, closed: () => closed };
    taps.push(tap);
    return { ready: Promise.resolve(), close() { if (!closed) { closed = true; opts.onStatus('closed', 'closed by app'); } } };
  };
  const host = createLinkHost({ app, approvals, connect, onStatus: (s, w) => statuses.push([s, w]) });
  const code = generatePairingSecret().code;
  const rpc = (tap, method, params, id) => tap.opts.handleLine(JSON.stringify({ jsonrpc: '2.0', id, method, params })).then((r) => JSON.parse(r));
  return { app, agent, host, approvals, statuses, taps, code, rpc, timers };
}

test('connect validates port, code and agent, and refuses when the app is locked', async () => {
  const r = await rig();
  await assert.rejects(r.host.connect({ port: 80, code: r.code, agentId: r.agent.agentId }), (e) => e instanceof LinkError && e.code === 'BAD_PORT');
  await assert.rejects(r.host.connect({ port: 4000, code: 'nope', agentId: r.agent.agentId }), (e) => e.code === 'BAD_CODE');
  await assert.rejects(r.host.connect({ port: 4000, code: r.code, agentId: 'agent-missing' }), (e) => e.code === 'BAD_AGENT');
  assert.equal(r.taps.length, 0, 'nothing connected on bad input');
  r.app.lock('manual');
  await assert.rejects(r.host.connect({ port: 4000, code: r.code, agentId: r.agent.agentId }), (e) => e.code === 'LOCKED' || e.code === 'BAD_AGENT' || /locked/i.test(e.message));
});

test('a connected agent reads and writes through the real vault under its real policy; the URL is loopback only', async () => {
  const r = await rig('log_expenses');
  await r.host.connect({ port: 4321, code: r.code, agentId: r.agent.agentId });
  assert.equal(r.taps[0].opts.url, 'ws://127.0.0.1:4321/');
  const tap = r.taps[0];
  await rpc0(r, tap);
  const add = await r.rpc(tap, 'tools/call', { name: 'add_expense', arguments: { idempotency_key: 'key-00000001', id: 'x1', date: '2026-12-02', amount_cents: 700, category: 'food', merchant: 'Deli' } }, 3);
  assert.equal(add.result.isError, false);
  assert.ok(r.app.list().some((e) => e.id === 'x1' && e.amountCents === 700), 'the expense is in the real vault');
});

async function rpc0(r, tap) {
  await r.rpc(tap, 'initialize', {}, 1);
  await tap.opts.handleLine(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }));
}

test('only one link at a time', async () => {
  const r = await rig();
  await r.host.connect({ port: 4321, code: r.code, agentId: r.agent.agentId });
  await assert.rejects(r.host.connect({ port: 4322, code: r.code, agentId: r.agent.agentId }), (e) => e.code === 'ALREADY_CONNECTED');
  r.host.disconnect();
  assert.equal(r.host.connected, false);
  await r.host.connect({ port: 4322, code: r.code, agentId: r.agent.agentId });
});

test('locking the app hangs up and denies every pending approval', async () => {
  const r = await rig('everything_except_delete');
  await r.host.connect({ port: 4321, code: r.code, agentId: r.agent.agentId });
  const tap = r.taps[0];
  await rpc0(r, tap);
  // edits need the human's approval under this template
  const pending = r.rpc(tap, 'tools/call', { name: 'update_expense', arguments: { idempotency_key: 'key-00000002', id: 'e1', patch: { merchant: 'Changed' } } }, 4);
  await new Promise((res) => setImmediate(res));
  assert.ok(r.approvals.current(), 'the human is being asked');
  r.app.lock('manual');
  const out = await pending;
  assert.equal(out.result.isError, true);
  assert.match(out.result.content[0].text, /Denied/);
  assert.equal(tap.closed(), true);
  assert.equal(r.host.connected, false);
  assert.ok(r.statuses.some(([s]) => s === 'closed'));
});

test('agent traffic does not keep the app unlocked: bridge calls are not user activity', async () => {
  const r = await rig('log_expenses');
  await r.host.connect({ port: 4321, code: r.code, agentId: r.agent.agentId });
  const tap = r.taps[0];
  await rpc0(r, tap);
  const AUTO = 5 * 60 * 1000;
  for (let i = 0; i < 4; i++) {
    r.timers.advance(AUTO / 2 - 1000);
    const l = await r.rpc(tap, 'tools/call', { name: 'list_expenses', arguments: {} }, 10 + i);
    if (l.result) assert.ok(l.result);
  }
  r.timers.advance(5000);
  assert.equal(r.app.status, 'locked', 'the idle timer ran out even though the agent kept calling');
});

test('a revoked agent is refused on the very next call', async () => {
  const r = await rig('log_expenses');
  await r.host.connect({ port: 4321, code: r.code, agentId: r.agent.agentId });
  const tap = r.taps[0];
  await rpc0(r, tap);
  await r.app.revokeAgent(r.agent.agentId);
  const add = await r.rpc(tap, 'tools/call', { name: 'add_expense', arguments: { idempotency_key: 'key-00000009', id: 'x9', date: '2026-12-02', amount_cents: 100, category: 'food', merchant: 'Late' } }, 5);
  assert.equal(add.result.isError, true);
  assert.ok(!r.app.list().some((e) => e.id === 'x9'));
});
