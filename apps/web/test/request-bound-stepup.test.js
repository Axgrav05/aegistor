// Request-bound step-up end to end: real Worker handler + real app + real MCP bridge (hook adapter).
// SYNTHETIC assertions only. Real authenticators/browsers are NOT exercised.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createApp } from '../src/app.js';
import { requestStepUp, consumeStepUp, StepUpError } from '../src/stepup.js';
import { stepupHookFromApp } from '../src/bridge-adapters.js';
import { createBridge, createFakeStore, createFakePolicy } from '../../../packages/mcp-bridge/src/index.js';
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
const D1 = 'a'.repeat(64);
const D2 = 'b'.repeat(64);

function stepupCredentials() {
  const auth = createAuthenticator();
  const c = { auth, gets: 0, cancel: false, tamper: null };
  c.create = async () => ({ rawId: ab(Buffer.from(auth.credentialId, 'base64url')), response: { getPublicKey: () => ab(Buffer.from(auth.publicKey, 'base64url')), getPublicKeyAlgorithm: () => -7 } });
  c.get = async (o) => {
    c.gets++;
    if (c.cancel) throw new Error('NotAllowedError');
    const a = auth.assert(b64u(o.publicKey.challenge), c.tamper ? { tamper: c.tamper } : {});
    return { rawId: ab(Buffer.from(a.credentialId, 'base64url')), response: { clientDataJSON: ab(Buffer.from(a.clientDataJSON, 'base64url')), authenticatorData: ab(Buffer.from(a.authenticatorData, 'base64url')), signature: ab(Buffer.from(a.signature, 'base64url')) } };
  };
  return c;
}

async function rig() {
  const wstore = createMemoryStorage();
  const handle = createHandler({ storage: () => wstore });
  const env = { TOKEN_SECRET: SECRET };
  const paths = [];
  let offline = false;
  const fetchFn = async (u, i) => { paths.push(new URL(u).pathname); if (offline) throw new TypeError('network down'); return handle(new Request(u, i), env); };
  const credentials = stepupCredentials();
  const timers = fakeTimers();
  const app = createApp({ storage: memStorage(), credentials, fetchFn, workerOrigin: WORKER, rpId: 'aegistor.test', setTimer: timers.setTimer, clearTimer: timers.clearTimer, sleep: async () => {} });
  const tok = await bearer();
  app.setToken(tok);
  await app.init();
  const ob = await app.beginOnboarding({});
  await ob.confirm(ob.recoveryKey.take());
  await app.enableStepUp();
  return { app, credentials, paths, tok, fetchFn, setOffline: (v) => { offline = v; } };
}
const seq = (paths) => paths.filter((p) => p.startsWith('/v1/stepup/') && !p.endsWith('/credential')).map((p) => p.split('/').pop());

test('confirmSensitive: one passkey gesture, then the server verifies and consumes it for exactly that request', async () => {
  const r = await rig();
  r.paths.length = 0;
  const out = await r.app.confirmSensitive({ action: 'export', bind: D1 });
  assert.deepEqual(out, { verified: true, action: 'export', bind: D1 });
  assert.equal(r.credentials.gets, 1);
  assert.deepEqual(seq(r.paths), ['challenge', 'verify', 'consume']);
});

test('every confirmation needs its own gesture (nothing is cached, even for the same request)', async () => {
  const r = await rig();
  await r.app.confirmSensitive({ action: 'export', bind: D1 });
  await r.app.confirmSensitive({ action: 'export', bind: D1 });
  await r.app.confirmSensitive({ action: 'delete', bind: D2 });
  assert.equal(r.credentials.gets, 3);
});

test('bad input is refused locally, before any network call or passkey prompt', async () => {
  const r = await rig();
  r.paths.length = 0;
  for (const a of [{ action: 'export', bind: 'short' }, { action: 'export', bind: 'A'.repeat(64) }, { action: 'export', bind: undefined }, { action: 'nope', bind: D1 }, { action: 'export', bind: 5 }]) {
    await assert.rejects(() => r.app.confirmSensitive(a), (e) => e instanceof StepUpError && ['BAD_BIND', 'BAD_ACTION'].includes(e.code), JSON.stringify(a));
  }
  assert.equal(r.credentials.gets, 0);
  assert.deepEqual(r.paths, []);
});

test('a cancelled or forged confirmation never reaches consume', async () => {
  const r = await rig();
  r.credentials.cancel = true;
  r.paths.length = 0;
  await assert.rejects(() => r.app.confirmSensitive({ action: 'delete', bind: D1 }), { code: 'CANCELLED' });
  assert.ok(!seq(r.paths).includes('consume'));
  r.credentials.cancel = false;
  r.credentials.tamper = 'sig';
  r.paths.length = 0;
  await assert.rejects(() => r.app.confirmSensitive({ action: 'delete', bind: D1 }), { code: 'DENIED' });
  assert.ok(!seq(r.paths).includes('consume'));
});

test('a token minted for request X is refused for request Y, and cannot be used twice (server enforced)', async () => {
  const r = await rig();
  const base = { fetchFn: r.fetchFn, workerOrigin: WORKER, token: r.tok, credentials: r.credentials, rpId: 'aegistor.test' };
  const minted = await requestStepUp({ ...base, action: 'delete', bind: D1 });
  assert.equal(minted.bind, D1);
  await assert.rejects(() => consumeStepUp({ ...base, stepupToken: minted.token, action: 'delete', bind: D2 }), { code: 'DENIED' });
  await assert.rejects(() => consumeStepUp({ ...base, stepupToken: minted.token, action: 'export', bind: D1 }), { code: 'DENIED' });
  assert.equal(await consumeStepUp({ ...base, stepupToken: minted.token, action: 'delete', bind: D1 }), true);
  await assert.rejects(() => consumeStepUp({ ...base, stepupToken: minted.token, action: 'delete', bind: D1 }), { code: 'DENIED' });
});

test('requestStepUp without bind is unchanged (ordinary step-up still works)', async () => {
  const r = await rig();
  const t = await r.app.stepUp('delete');
  assert.equal(t.bind, undefined);
});

test('the real bridge + the hook adapter: export succeeds only with a server-verified, request-bound confirmation', async () => {
  const r = await rig();
  const binds = [];
  const hook = stepupHookFromApp((a) => { binds.push(a.bind); return r.app.confirmSensitive(a); });
  const bridge = createBridge({ agentId: 'agent-1', store: createFakeStore(), policy: createFakePolicy({ decisions: { export_all: 'allow', delete_expense: 'allow' } }), stepup: hook });
  await bridge.handleMessage({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} });
  await bridge.handleMessage({ jsonrpc: '2.0', method: 'notifications/initialized' });
  const call = (name, args) => bridge.handleMessage({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name, arguments: args } });

  const ok = await call('export_all', {});
  assert.equal(ok.result.isError, false);
  assert.equal(binds.length, 1);
  assert.match(binds[0], /^[0-9a-f]{64}$/, 'the bind is the bridge request digest');
  assert.equal(r.credentials.gets, 1);

  // cancelled gesture -> the bridge denies and the row survives
  r.credentials.cancel = true;
  const denied = await call('delete_expense', { idempotency_key: 'key-00000001', id: 'e1' });
  assert.equal(denied.result.isError, true);
  assert.equal(denied.result.structuredContent.code, 'STEPUP_REQUIRED');
  r.credentials.cancel = false;

  // server unreachable -> denied, never "assumed ok"
  r.setOffline(true);
  const offline = await call('delete_expense', { idempotency_key: 'key-00000002', id: 'e1' });
  assert.equal(offline.result.structuredContent.code, 'STEPUP_REQUIRED');
  r.setOffline(false);
});

test('stepupHookFromApp: any failure answers verified:false; success echoes the request', async () => {
  const req = { action: 'delete', nonce: 'n1', requestDigest: D1 };
  assert.deepEqual(await stepupHookFromApp(async () => true)(req), { verified: true, action: 'delete', nonce: 'n1', requestDigest: D1 });
  assert.deepEqual(await stepupHookFromApp(async () => { throw new Error('nope'); })(req), { verified: false });
  assert.throws(() => stepupHookFromApp(null), TypeError);
});
