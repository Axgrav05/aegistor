import { test } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import crypto from 'node:crypto';
import { PassThrough } from 'node:stream';
import {
  generatePairingSecret, encodePairingCode, decodePairingCode, tabHello, proxyChallenge, tabFinish, proxyFinish, LinkError,
} from '../src/session.js';
import { createProxy } from '../src/proxy.js';
import { connectTab } from '../src/tab.js';
import { createBridge, createFakeStore, createFakePolicy } from '../../mcp-bridge/src/index.js';

const ORIGIN = 'https://app.example';
const rejects = (p, code) => assert.rejects(p, (e) => e instanceof LinkError && (code ? e.code === code : true));

async function pair(k0 = generatePairingSecret().bytes) {
  const hello = tabHello();
  const ch = await proxyChallenge(k0, hello.msg);
  const fin = await tabFinish(k0, hello.tn, ch.msg);
  const proxy = await proxyFinish(k0, ch, fin.msg);
  return { tab: fin.session, proxy, k0 };
}

test('pairing code: round trip, case and dashes ignored, malformed refused', () => {
  const { bytes, code } = generatePairingSecret();
  assert.match(code, /^([0-9A-HJKMNP-TV-Z]{4}-){7}[0-9A-HJKMNP-TV-Z]{4}$/);
  assert.deepEqual(decodePairingCode(code), bytes);
  assert.deepEqual(decodePairingCode(code.toLowerCase().replaceAll('-', ' ')), bytes);
  for (const bad of ['', 'x', code.slice(0, -1), code + 'A', code.replace(/^./, 'U'), null, 5]) {
    assert.throws(() => decodePairingCode(bad), (e) => e instanceof LinkError && e.code === 'BAD_SECRET');
  }
  assert.throws(() => encodePairingCode(new Uint8Array(19)), LinkError);
});

test('handshake: both sides agree and messages flow both ways', async () => {
  const { tab, proxy } = await pair();
  assert.deepEqual(await proxy.open(await tab.seal({ a: 1 })), { a: 1 });
  assert.deepEqual(await tab.open(await proxy.seal({ b: 2 })), { b: 2 });
});

test('handshake: a different secret fails on both sides', async () => {
  const a = generatePairingSecret().bytes, b = generatePairingSecret().bytes;
  const hello = tabHello();
  const ch = await proxyChallenge(a, hello.msg);
  await rejects(tabFinish(b, hello.tn, ch.msg), 'BAD_PROOF'); // tab does not trust a proxy without the secret
  const fin = await tabFinish(a, hello.tn, ch.msg);
  await rejects(proxyFinish(b, ch, fin.msg), 'BAD_PROOF'); // proxy does not trust a tab without the secret
});

test('handshake: malformed messages are refused', async () => {
  const k0 = generatePairingSecret().bytes;
  await rejects(proxyChallenge(k0, null), 'BAD_HANDSHAKE');
  await rejects(proxyChallenge(k0, { t: 'hello', v: 2, n: 'AAAA' }), 'BAD_HANDSHAKE');
  await rejects(proxyChallenge(k0, { t: 'hello', v: 1, n: 'AAAA' }), 'BAD_HANDSHAKE'); // wrong nonce length
  const hello = tabHello();
  const ch = await proxyChallenge(k0, hello.msg);
  await rejects(tabFinish(k0, hello.tn, { ...ch.msg, p: 'AAAA' }), 'BAD_PROOF');
  await rejects(proxyFinish(k0, ch, { t: 'proof', p: 'AAAA' }), 'BAD_PROOF');
  await rejects(proxyFinish(k0, ch, { t: 'nope' }), 'BAD_HANDSHAKE');
});

test('handshake: a proof cannot be replayed into a new session (fresh nonces)', async () => {
  const k0 = generatePairingSecret().bytes;
  const h1 = tabHello(); const c1 = await proxyChallenge(k0, h1.msg); const f1 = await tabFinish(k0, h1.tn, c1.msg);
  const h2 = tabHello(); const c2 = await proxyChallenge(k0, h2.msg);
  await rejects(proxyFinish(k0, c2, f1.msg), 'BAD_PROOF');
});

test('session: replayed, duplicated, dropped and reordered frames end the session', async () => {
  for (const attack of ['replay', 'skip', 'reorder']) {
    const { tab, proxy } = await pair();
    const f0 = await tab.seal({ n: 0 });
    const f1 = await tab.seal({ n: 1 });
    const f2 = await tab.seal({ n: 2 });
    if (attack === 'replay') { await proxy.open(f0); await rejects(proxy.open(f0), 'REPLAY_OR_REORDER'); }
    if (attack === 'skip') await rejects(proxy.open(f1), 'REPLAY_OR_REORDER');
    if (attack === 'reorder') { await proxy.open(f0); await rejects(proxy.open(f2), 'REPLAY_OR_REORDER'); }
    assert.equal(proxy.dead, true);
    await rejects(proxy.open(f1), 'SESSION_DEAD'); // nothing works after the first failure
  }
});

test('session: tampering, truncation, junk and a reflected frame are rejected', async () => {
  const mk = async () => { const s = await pair(); return { ...s, f: await s.tab.seal({ x: 'secret' }) }; };
  let { proxy, f } = await mk();
  const raw = Buffer.from(f, 'base64url'); raw[raw.length - 1] ^= 1;
  await rejects(proxy.open(raw.toString('base64url')), 'BAD_TAG');
  ({ proxy, f } = await mk());
  await rejects(proxy.open(f.slice(0, 20)), 'BAD_FRAME');
  ({ proxy } = await mk());
  await rejects(proxy.open('!!!'), 'BAD_FRAME');
  ({ proxy, f } = await mk());
  const own = await proxy.seal({ y: 1 });
  await rejects(proxy.open(own), 'BAD_TAG'); // a frame sent by the proxy does not open as a tab frame (direction in the key and AAD)
  const x = await mk();
  const y = await mk(); // other secret, same structure
  await rejects(y.proxy.open(x.f), 'BAD_TAG');
});

test('session: oversized plaintext refused on send', async () => {
  const { tab } = await pair();
  await rejects(tab.seal({ s: 'x'.repeat(1024 * 1024 + 10) }), 'TOO_LARGE');
});

// ---- real sockets ----

function startProxy(over = {}) {
  const secret = generatePairingSecret().bytes;
  const input = new PassThrough();
  const lines = [];
  const output = { write: (s) => { for (const l of s.split('\n')) if (l) lines.push(JSON.parse(l)); } };
  const proxy = createProxy({ secret, allowedOrigin: ORIGIN, input, output, requestTimeoutMs: 2000, handshakeTimeoutMs: 1000, log: (m) => process.env.DBG && console.log('LOG', m), ...over });
  return { secret, input, lines, proxy };
}
const send = (input, obj) => input.write(JSON.stringify(obj) + '\n');
const until = async (cond, ms = 3000) => { const t = Date.now(); while (!cond()) { if (Date.now() - t > ms) throw new Error('timeout'); await new Promise((r) => setTimeout(r, 10)); } };
const tabFor = (port, secret, handleLine, over = {}) =>
  connectTab({ url: `ws://127.0.0.1:${port}/`, secret, handleLine, wsOptions: { headers: { Origin: ORIGIN } }, ...over });

function rawUpgrade(port, headers, extra = Buffer.alloc(0)) {
  return new Promise((resolve) => {
    const s = net.connect(port, '127.0.0.1');
    let got = Buffer.alloc(0);
    const h = { Host: `127.0.0.1:${port}`, Upgrade: 'websocket', Connection: 'Upgrade', 'Sec-WebSocket-Version': '13', 'Sec-WebSocket-Key': crypto.randomBytes(16).toString('base64'), ...headers };
    s.write(`GET / HTTP/1.1\r\n${Object.entries(h).filter(([, v]) => v !== null).map(([k, v]) => `${k}: ${v}`).join('\r\n')}\r\n\r\n`);
    if (extra.length) s.write(extra);
    s.on('data', (d) => { got = Buffer.concat([got, d]); });
    s.on('close', () => resolve({ status: got.toString('latin1').split('\r\n')[0], raw: got }));
    s.on('error', () => resolve({ status: 'error', raw: got }));
    setTimeout(() => { s.destroy(); }, 500);
  });
}

test('proxy answers "locked" immediately when no tab is connected, and drops notifications', async () => {
  const { input, lines, proxy } = startProxy();
  await proxy.start();
  send(input, { jsonrpc: '2.0', id: 1, method: 'tools/list' });
  send(input, { jsonrpc: '2.0', method: 'notifications/initialized' });
  await until(() => lines.length === 1);
  assert.equal(lines[0].id, 1);
  assert.equal(lines[0].error.code, -32001);
  assert.match(lines[0].error.message, /locked|not connected/);
  input.write('not json\n');
  await until(() => lines.length === 2);
  assert.equal(lines[1].error.code, -32700);
  await proxy.stop();
});

test('end to end: MCP client -> proxy -> encrypted link -> real bridge in the "tab" -> reply; lock and reconnect', async () => {
  const { secret, input, lines, proxy } = startProxy();
  const { port } = await proxy.start();
  const mkBridge = () => createBridge({ agentId: 'agent-1', store: createFakeStore(), policy: createFakePolicy() });
  let bridge = mkBridge();
  const status = [];
  const tab = tabFor(port, secret, (l) => bridge.handleLine(l), { onStatus: (s) => status.push(s) });
  await tab.ready;

  send(input, { jsonrpc: '2.0', id: 'i', method: 'initialize', params: {} });
  send(input, { jsonrpc: '2.0', method: 'notifications/initialized' });
  send(input, { jsonrpc: '2.0', id: 2, method: 'tools/list' });
  await until(() => lines.length === 2);
  assert.equal(lines[0].id, 'i');
  assert.ok(lines[0].result.serverInfo);
  assert.ok(lines[1].result.tools.length > 3);

  tab.close(); // the app locks
  await until(() => status.includes('closed'));
  send(input, { jsonrpc: '2.0', id: 3, method: 'tools/list' });
  await until(() => lines.length === 3);
  assert.equal(lines[2].error.code, -32001);

  // the app is unlocked again: a new tab session. The proxy replays the client's handshake so tools keep working
  bridge = mkBridge();
  const tab2 = tabFor(port, secret, (l) => bridge.handleLine(l));
  await tab2.ready;
  send(input, { jsonrpc: '2.0', id: 4, method: 'tools/list' });
  await until(() => lines.length === 4);
  assert.equal(lines[3].id, 4);
  assert.ok(lines[3].result.tools.length > 3, 'no duplicate initialize reply leaked to the client');
  tab2.close();
  await proxy.stop();
});

test('pending requests fail fast when the tab disappears, and time out when it stalls', async () => {
  const { secret, input, lines, proxy } = startProxy({ requestTimeoutMs: 300 });
  const { port } = await proxy.start();
  let release;
  const stall = new Promise((r) => { release = r; });
  const tab = tabFor(port, secret, async () => { await stall; return null; });
  await tab.ready;
  send(input, { jsonrpc: '2.0', id: 1, method: 'ping' });
  await until(() => lines.length === 1);
  assert.match(lines[0].error.message, /did not answer/);
  send(input, { jsonrpc: '2.0', id: 2, method: 'ping' });
  tab.close();
  await until(() => lines.length === 2);
  assert.equal(lines[1].error.code, -32001);
  release();
  await proxy.stop();
});

test('a tab with the wrong secret is refused, and repeated failures lock the proxy', async () => {
  const { secret, input, lines, proxy } = startProxy({ maxFailedHandshakes: 3 });
  const { port } = await proxy.start();
  const wrong = generatePairingSecret().bytes;
  for (let i = 0; i < 3; i++) {
    const t = tabFor(port, wrong, async () => null);
    await assert.rejects(t.ready);
    await new Promise((r) => setTimeout(r, 80)); // let the proxy see the close before the next attempt
  }
  await new Promise((r) => setTimeout(r, 100));
  const good = tabFor(port, secret, async () => null);
  await assert.rejects(good.ready); // locked until restart, even with the right secret
  send(input, { jsonrpc: '2.0', id: 1, method: 'ping' });
  await until(() => lines.length === 1);
  assert.equal(lines[0].error.code, -32001);
  await proxy.stop();
});

test('Host and Origin enforcement', async () => {
  const { proxy } = startProxy();
  const { port } = await proxy.start();
  const ok = await rawUpgrade(port, { Origin: ORIGIN });
  assert.match(ok.status, /101/);
  assert.match((await rawUpgrade(port, {})).status, /403/, 'no Origin');
  assert.match((await rawUpgrade(port, { Origin: 'https://evil.example' })).status, /403/, 'foreign Origin');
  assert.match((await rawUpgrade(port, { Origin: ORIGIN + '/' })).status, /403/, 'non-canonical Origin');
  assert.match((await rawUpgrade(port, { Origin: ORIGIN, Host: `evil.example:${port}` })).status, /403/, 'rebinding Host');
  assert.match((await rawUpgrade(port, { Origin: ORIGIN, Host: '127.0.0.1:1' })).status, /403/, 'wrong port in Host');
  assert.match((await rawUpgrade(port, { Origin: ORIGIN, Host: null })).status, /403|400/, 'no Host');
  assert.match((await rawUpgrade(port, { Origin: ORIGIN, 'Sec-WebSocket-Version': '8' })).status, /400/, 'bad version');
  assert.match((await rawUpgrade(port, { Origin: ORIGIN, 'Sec-WebSocket-Key': 'short' })).status, /400/, 'bad key');
  await proxy.stop();
});

test('frame rules: unmasked, binary, fragmented and oversize frames close the connection', async () => {
  const { proxy } = startProxy();
  const { port } = await proxy.start();
  const frame = (b0, payload, masked) => {
    const m = Buffer.from([1, 2, 3, 4]);
    const p = Buffer.from(payload);
    const body = masked ? Buffer.from(p.map((x, i) => x ^ m[i & 3])) : p;
    return Buffer.concat([Buffer.from([b0, (masked ? 0x80 : 0) | p.length]), masked ? m : Buffer.alloc(0), body]);
  };
  const closesWith = async (buf) => {
    const r = await rawUpgrade(port, { Origin: ORIGIN }, buf);
    const i = r.raw.indexOf('\r\n\r\n') + 4;
    const rest = r.raw.subarray(i);
    return rest.length >= 4 && rest[0] === 0x88 ? rest.readUInt16BE(2) : null;
  };
  assert.equal(await closesWith(frame(0x81, 'hi', false)), 1002, 'unmasked');
  assert.equal(await closesWith(frame(0x82, 'hi', true)), 1003, 'binary');
  assert.equal(await closesWith(frame(0x01, 'hi', true)), 1003, 'fragmented');
  assert.equal(await closesWith(frame(0xc1, 'hi', true)), 1002, 'reserved bit');
  const huge = Buffer.concat([Buffer.from([0x81, 0xff]), Buffer.alloc(8)]);
  huge.writeBigUInt64BE(1n << 40n, 2);
  assert.equal(await closesWith(Buffer.concat([huge, Buffer.alloc(4)])), 1009, 'oversize');
  await proxy.stop();
});

test('only one tab at a time', async () => {
  const { secret, proxy } = startProxy();
  const { port } = await proxy.start();
  const first = tabFor(port, secret, async () => null);
  await first.ready;
  const second = tabFor(port, secret, async () => null);
  await assert.rejects(second.ready);
  first.close();
  await proxy.stop();
});

test('tab refuses to connect anywhere but loopback ws://127.0.0.1:<port>', () => {
  const s = generatePairingSecret().bytes;
  for (const url of ['ws://localhost:1234/', 'wss://127.0.0.1:1234/', 'ws://127.0.0.1/', 'ws://127.0.0.1:1234/x', 'ws://u:p@127.0.0.1:1234/', 'ws://evil.example:1234/', 'ws://127.0.0.1:1234/?a=1', 'http://127.0.0.1:1234/']) {
    assert.throws(() => connectTab({ url, secret: s, handleLine: async () => null }), (e) => e instanceof LinkError && e.code === 'BAD_URL', url);
  }
});
