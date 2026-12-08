// SPDX-License-Identifier: Apache-2.0
// Minimal RFC 6455 WebSocket server for the loopback link (Node only, zero dependencies). Deliberately narrow:
// loopback bind, exact Host and Origin match, one connection at a time, masked text frames only, no fragmentation,
// no extensions, a hard payload cap. Anything unexpected closes the socket.

import http from 'node:http';
import crypto from 'node:crypto';

const GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const REJECT = (res, code) => { res.writeHead(code, { Connection: 'close', 'Content-Length': '0' }); res.end(); };

/**
 * @param {{allowedOrigin:string, port?:number, maxPayload?:number, handshakeTimeoutMs?:number,
 *   onConnection:(c:{send:(text:string)=>void, close:(code?:number)=>void, onMessage:(cb:(text:string)=>void)=>void, onClose:(cb:()=>void)=>void})=>void}} opts
 */
export function createWsServer(opts) {
  const maxPayload = opts.maxPayload ?? 1024 * 1024 + 1024;
  let active = null;
  let boundPort = 0;
  const hostOk = (h) => h === `127.0.0.1:${boundPort}` || h === `localhost:${boundPort}`;
  const server = http.createServer((req, res) => REJECT(res, 404));
  server.headersTimeout = 10000;
  server.requestTimeout = 10000;
  server.maxHeadersCount = 40;

  server.on('upgrade', (req, socket, head) => {
    const refuse = (code) => { socket.end(`HTTP/1.1 ${code} Refused\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`); };
    const h = req.headers;
    if (req.method !== 'GET' || !hostOk(h.host)) return refuse(403);
    if (h.origin !== opts.allowedOrigin) return refuse(403);
    if (String(h.upgrade).toLowerCase() !== 'websocket' || !/(^|,\s*)upgrade(\s*,|$)/i.test(String(h.connection))) return refuse(400);
    if (h['sec-websocket-version'] !== '13') return refuse(400);
    const key = h['sec-websocket-key'];
    if (typeof key !== 'string' || Buffer.from(key, 'base64').length !== 16) return refuse(400);
    if (active) return refuse(409);

    const accept = crypto.createHash('sha1').update(key + GUID).digest('base64');
    socket.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`);
    socket.setNoDelay(true);
    socket.setTimeout(0);
    active = socket;

    let onMsg = () => {};
    let onClose = () => {};
    let closed = false;
    let buf = Buffer.alloc(0);
    const writeFrame = (opcode, payload) => {
      if (socket.destroyed) return;
      const n = payload.length;
      const head = n < 126 ? Buffer.from([0x80 | opcode, n]) : n < 65536
        ? Buffer.from([0x80 | opcode, 126, n >> 8, n & 255])
        : (() => { const b = Buffer.alloc(10); b[0] = 0x80 | opcode; b[1] = 127; b.writeBigUInt64BE(BigInt(n), 2); return b; })();
      socket.write(Buffer.concat([head, payload]));
    };
    const close = (code = 1000) => {
      if (closed) return;
      closed = true;
      const p = Buffer.alloc(2); p.writeUInt16BE(code);
      try { writeFrame(8, p); } catch {}
      socket.end();
    };
    const finish = () => { if (active === socket) active = null; if (!closed) closed = true; try { onClose(); } catch {} onClose = () => {}; onMsg = () => {}; };
    socket.on('close', finish);
    socket.on('error', () => socket.destroy());

    const onData = (chunk) => {
      if (closed) return;
      buf = Buffer.concat([buf, chunk]);
      if (buf.length > maxPayload + 16) return close(1009);
      for (;;) {
        if (buf.length < 2) return;
        const b0 = buf[0], b1 = buf[1];
        if ((b0 & 0x70) !== 0) return close(1002);
        if ((b0 & 0x80) === 0) return close(1003); // fragmentation not supported
        if ((b1 & 0x80) === 0) return close(1002); // client frames must be masked
        const opcode = b0 & 0x0f;
        let len = b1 & 0x7f, off = 2;
        if (len === 126) { if (buf.length < 4) return; len = buf.readUInt16BE(2); off = 4; }
        else if (len === 127) {
          if (buf.length < 10) return;
          const big = buf.readBigUInt64BE(2);
          if (big > BigInt(maxPayload)) return close(1009);
          len = Number(big); off = 10;
        }
        if (len > maxPayload) return close(1009);
        if (opcode >= 8 && len > 125) return close(1002);
        if (buf.length < off + 4 + len) return;
        const mask = buf.subarray(off, off + 4);
        const data = Buffer.from(buf.subarray(off + 4, off + 4 + len));
        for (let i = 0; i < data.length; i++) data[i] ^= mask[i & 3];
        buf = buf.subarray(off + 4 + len);
        if (opcode === 1) {
          let text;
          try { text = new TextDecoder('utf-8', { fatal: true }).decode(data); } catch { return close(1007); }
          onMsg(text);
        } else if (opcode === 8) { return close(1000); }
        else if (opcode === 9) { writeFrame(10, data); }
        else if (opcode === 10) { /* unsolicited pong: ignore */ }
        else { return close(1003); }
        if (closed) return;
      }
    };
    socket.on('data', onData);

    opts.onConnection({
      send: (text) => { if (!closed) writeFrame(1, Buffer.from(text, 'utf8')); },
      close,
      onMessage: (cb) => { onMsg = cb; },
      onClose: (cb) => { onClose = cb; if (closed && socket.destroyed) cb(); },
    });
    if (head && head.length) onData(head); // bytes that arrived with the upgrade request
  });

  return {
    /** @returns {Promise<number>} the bound port */
    listen: () => new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(opts.port ?? 0, '127.0.0.1', () => { boundPort = server.address().port; resolve(boundPort); });
    }),
    close: () => new Promise((resolve) => { if (active) active.destroy(); server.close(() => resolve()); server.closeAllConnections?.(); }),
    get port() { return boundPort; },
  };
}
