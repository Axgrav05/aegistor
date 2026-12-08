// SPDX-License-Identifier: Apache-2.0
// Tab side of the loopback link (browser or Node; uses the standard WebSocket and WebCrypto). It connects to the proxy,
// proves it holds the pairing secret, and answers each request line by calling `handleLine` (the bridge core running in
// this tab). It never initiates anything: it only answers. Locking the app calls `close()`, which tells the proxy and ends
// the session; the secret is not reused for anything else.

import { tabHello, tabFinish, LinkError } from './session.js';

/**
 * @param {{url:string, secret:Uint8Array, handleLine:(line:string)=>Promise<string|null>, WebSocketImpl?:any, wsOptions?:object,
 *   onStatus?:(s:'connecting'|'connected'|'closed', why?:string)=>void, handshakeTimeoutMs?:number}} opts
 * @returns {{close:()=>void, ready:Promise<void>}}
 */
export function connectTab(opts) {
  const WS = opts.WebSocketImpl ?? globalThis.WebSocket;
  const status = opts.onStatus ?? (() => {});
  const u = new URL(opts.url);
  if (u.protocol !== 'ws:' || (u.hostname !== '127.0.0.1') || !u.port || u.username || u.password || u.pathname !== '/' || u.search || u.hash) {
    throw new LinkError('BAD_URL', 'The link only connects to ws://127.0.0.1:<port>');
  }
  const target = `ws://127.0.0.1:${u.port}/`;
  const ws = opts.wsOptions ? new WS(target, opts.wsOptions) : new WS(target); // wsOptions: Node tests only (Origin header)
  let session = null;
  let hello = null;
  let finished = false;
  let accepted = false;
  let timer;
  let chain = Promise.resolve();
  let resolveReady, rejectReady;
  const ready = new Promise((res, rej) => { resolveReady = res; rejectReady = rej; });
  ready.catch(() => {});
  status('connecting');
  const end = (why) => {
    if (finished) return;
    finished = true;
    clearTimeout(timer);
    session = null;
    try { ws.close(1000); } catch {}
    status('closed', why);
    rejectReady(new LinkError('CLOSED', why));
  };
  timer = setTimeout(() => { if (!accepted) end('handshake timeout'); }, opts.handshakeTimeoutMs ?? 10000);

  ws.onopen = () => { hello = tabHello(); ws.send(JSON.stringify(hello.msg)); };
  ws.onerror = () => end('connection failed');
  ws.onclose = () => end('closed');
  ws.onmessage = (ev) => {
    const text = ev.data;
    if (typeof text !== 'string') return end('binary frame');
    chain = chain.then(async () => {
      if (finished) return;
      try {
        if (!session) {
          const f = await tabFinish(opts.secret, hello.tn, JSON.parse(text));
          ws.send(JSON.stringify(f.msg));
          session = f.session;
          return; // not connected until the proxy confirms it accepted our proof
        }
        const m = await session.open(text);
        if (!accepted) {
          if (!m || m.t !== 'ready') return end('unexpected message');
          accepted = true;
          clearTimeout(timer);
          status('connected');
          resolveReady();
          return;
        }
        if (!m || m.t !== 'q' || typeof m.line !== 'string') return end('unexpected message');
        let id = null;
        try { const j = JSON.parse(m.line); if (j && (typeof j.id === 'string' || typeof j.id === 'number')) id = j.id; } catch {}
        const reply = await opts.handleLine(m.line);
        if (reply !== null && reply !== undefined && id !== null && !finished) ws.send(await session.seal({ t: 'r', id, line: reply }));
      } catch (e) { end(e instanceof LinkError ? e.code : 'error'); }
    });
  };

  return {
    ready,
    close() {
      if (finished) return;
      const s = session;
      if (s) { void s.seal({ t: 'bye' }).then((f) => { try { ws.send(f); } catch {} end('closed by app'); }, () => end('closed by app')); }
      else end('closed by app');
    },
  };
}
