// SPDX-License-Identifier: Apache-2.0
// The keyless stdio proxy. It relays newline-delimited JSON-RPC between an MCP client (stdin/stdout) and the unlocked
// app tab over the encrypted loopback link. It holds no vault data and no keys other than the pairing secret, never
// caches a reply, and never queues a request for later: with no tab connected it answers "vault locked" at once.

import { createWsServer } from './ws.js';
import { proxyChallenge, proxyFinish, LinkError } from './session.js';

export const E_LOCKED = -32001;
const MAX_LINE = 1024 * 1024;

/**
 * @param {{secret:Uint8Array, allowedOrigin:string, input:AsyncIterable<Buffer|string>, output:{write:(s:string)=>any},
 *   port?:number, requestTimeoutMs?:number, handshakeTimeoutMs?:number, maxFailedHandshakes?:number, maxPending?:number,
 *   log?:(msg:string)=>void}} opts
 */
export function createProxy(opts) {
  const log = opts.log ?? (() => {});
  const requestTimeout = opts.requestTimeoutMs ?? 120000;
  const handshakeTimeout = opts.handshakeTimeoutMs ?? 10000;
  const maxFailed = opts.maxFailedHandshakes ?? 5;
  const maxPending = opts.maxPending ?? 32;
  let session = null;
  let conn = null;
  let failed = 0;
  let locked = false;
  /** @type {Map<string, {timer:any, silent:boolean}>} */
  const pending = new Map();
  let initLine = null;
  let initializedLine = null;

  const out = (obj) => opts.output.write(JSON.stringify(obj) + '\n');
  const rpcError = (id, message) => out({ jsonrpc: '2.0', id, error: { code: E_LOCKED, message } });
  const key = (id) => `${typeof id}:${id}`;

  function failPending(message) {
    for (const [k, p] of pending) {
      clearTimeout(p.timer);
      if (!p.silent) rpcError(p.id, message);
    }
    pending.clear();
  }

  function dropSession(message) {
    session = null;
    if (conn) { const c = conn; conn = null; try { c.close(1000); } catch {} }
    failPending(message);
  }

  async function establish(c) {
    let stage = 'hello';
    let ch = null;
    let counted = false;
    const bad = (why) => {
      clearTimeout(timer);
      if (counted) return;
      counted = true;
      failed++;
      log(`handshake refused: ${why}`);
      if (failed >= maxFailed) { locked = true; log('too many failed handshakes: proxy locked until restart'); void server.close(); }
      c.close(1008);
    };
    const timer = setTimeout(() => { if (stage !== 'done') bad('timeout'); }, handshakeTimeout);
    let chain = Promise.resolve();
    c.onMessage((text) => {
      chain = chain.then(async () => {
        if (stage === 'done') return onFrame(c, text);
        let msg;
        try { msg = JSON.parse(text); } catch { return bad('not json'); }
        try {
          if (stage === 'hello') {
            ch = await proxyChallenge(opts.secret, msg);
            stage = 'proof';
            c.send(JSON.stringify(ch.msg));
          } else if (stage === 'proof') {
            const s = await proxyFinish(opts.secret, ch, msg);
            clearTimeout(timer);
            stage = 'done';
            session = s; conn = c;
            log('tab connected');
            c.send(await s.seal({ t: 'ready' })); // tells the tab its proof was accepted
            replayInit();
          }
        } catch (e) { bad(e instanceof LinkError ? e.code : 'error'); }
      });
    });
    c.onClose(() => {
      clearTimeout(timer);
      if (stage !== 'done') bad('closed during handshake'); // a failed pairing (for example a wrong code) counts
      if (conn === c) { log('tab disconnected'); dropSession('Aegistor app disconnected or locked'); }
    });
  }

  async function onFrame(c, text) {
    let m;
    try { m = await session.open(text); } catch { log('session closed: bad frame'); return dropSession('Aegistor link error'); }
    if (m && m.t === 'r' && typeof m.line === 'string' && (typeof m.id === 'string' || typeof m.id === 'number')) {
      const k = key(m.id);
      const p = pending.get(k);
      if (!p) return; // unsolicited or late: ignore
      clearTimeout(p.timer); pending.delete(k);
      if (!p.silent) opts.output.write(m.line + '\n');
    } else if (m && m.t === 'bye') {
      dropSession('Aegistor app locked');
    } else {
      log('session closed: unexpected message'); dropSession('Aegistor link error');
    }
  }

  async function sendToTab(line, id, silent) {
    const s = session;
    const k = key(id);
    const timer = setTimeout(() => {
      if (pending.delete(k) && !silent) rpcError(id, 'Aegistor app did not answer in time');
    }, requestTimeout);
    pending.set(k, { timer, silent, id });
    try { conn.send(await s.seal({ t: 'q', line })); }
    catch { clearTimeout(timer); pending.delete(k); if (!silent) rpcError(id, 'Aegistor link error'); }
  }

  async function sendNotification(line) {
    try { conn.send(await session.seal({ t: 'q', line })); } catch { /* the session is dying anyway */ }
  }

  /** A new tab session is brand new to the bridge: replay the client's handshake silently so tools keep working. */
  function replayInit() {
    if (!initLine) return;
    // Both seal synchronously (counter assigned in call order), so no client request can slip between them.
    void sendToTab(initLine.line, initLine.id, true);
    if (initializedLine) void sendNotification(initializedLine);
  }

  function handleLine(line) {
    let msg;
    try { msg = JSON.parse(line); } catch { return out({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }); }
    const isReq = msg && typeof msg === 'object' && !Array.isArray(msg) && Object.hasOwn(msg, 'id') && (typeof msg.id === 'string' || typeof msg.id === 'number');
    if (msg && msg.method === 'initialize' && isReq) initLine = { line, id: msg.id };
    if (msg && msg.method === 'notifications/initialized' && !isReq) initializedLine = line;
    if (!isReq) { if (session) void sendNotification(line); return; }
    if (!session) return rpcError(msg.id, 'Aegistor is locked or the app is not connected. Unlock the app and pair it, then retry.');
    if (pending.size >= maxPending) return rpcError(msg.id, 'Too many requests in flight');
    if (pending.has(key(msg.id))) return rpcError(msg.id, 'Duplicate request id in flight');
    void sendToTab(line, msg.id, false);
  }

  async function pump() {
    let buf = '';
    let skipping = false;
    for await (const chunk of opts.input) {
      buf += typeof chunk === 'string' ? chunk : chunk.toString('utf8');
      let i;
      while ((i = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, i); buf = buf.slice(i + 1);
        if (skipping) { skipping = false; continue; }
        if (line.trim()) handleLine(line);
      }
      if (buf.length > MAX_LINE) {
        out({ jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Request too large' } });
        buf = ''; skipping = true;
      }
    }
    if (buf.trim() && !skipping) handleLine(buf);
  }

  const server = createWsServer({
    allowedOrigin: opts.allowedOrigin,
    port: opts.port ?? 0,
    onConnection: (c) => { if (locked) return c.close(1008); void establish(c); },
  });

  return {
    /** Starts listening and reading stdin. Resolves with the bound port once listening; `done` settles when input ends. */
    async start() {
      const port = await server.listen();
      const done = pump().finally(() => { dropSession('Aegistor proxy stopped'); return server.close(); });
      return { port, done };
    },
    stop: () => { dropSession('Aegistor proxy stopped'); return server.close(); },
  };
}
