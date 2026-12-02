// Test doubles for browser APIs. Synthetic data only. Nothing here touches a real browser.
import { createHash } from 'node:crypto';

export function memStorage() {
  const m = new Map();
  return {
    m,
    async getItem(k) { return m.has(k) ? m.get(k) : null; },
    async setItem(k, v) { m.set(k, String(v)); },
    async removeItem(k) { m.delete(k); },
  };
}

/** Mock navigator.credentials with a deterministic PRF per credential+salt. */
export function mockCredentials({ prf = true, evalAtCreate = true, failCreate = false } = {}) {
  const creds = new Map(); // idHex -> secret
  const calls = { create: 0, get: 0 };
  const out = (secret, salt) => new Uint8Array(createHash('sha256').update(secret).update(salt).digest());
  const ab = (u8) => u8.buffer.slice(u8.byteOffset, u8.byteOffset + u8.byteLength);
  return {
    calls, creds,
    async create(opts) {
      calls.create++;
      if (failCreate) throw new Error('NotAllowedError');
      const id = new Uint8Array(16).map((_, i) => (calls.create * 37 + i * 11) % 251 + 1);
      const secret = Buffer.from(`secret-${calls.create}`);
      creds.set(Buffer.from(id).toString('hex'), secret);
      const salt = opts.publicKey.extensions.prf.eval.first;
      return {
        rawId: ab(id),
        response: { getTransports: () => ['internal'] },
        getClientExtensionResults: () => (prf
          ? { prf: { enabled: true, ...(evalAtCreate ? { results: { first: ab(out(secret, salt)) } } : {}) } }
          : {}),
      };
    },
    async get(opts) {
      calls.get++;
      const allow = opts.publicKey.allowCredentials;
      const match = allow.find((c) => creds.has(Buffer.from(c.id).toString('hex')));
      if (!match) throw new Error('NotAllowedError');
      const secret = creds.get(Buffer.from(match.id).toString('hex'));
      return {
        rawId: ab(new Uint8Array(match.id)),
        getClientExtensionResults: () => (prf ? { prf: { results: { first: ab(out(secret, opts.publicKey.extensions.prf.eval.first)) } } } : {}),
      };
    },
  };
}

/** Manual timers. */
export function fakeTimers() {
  let t = 0; let next = 1; const q = new Map();
  return {
    setTimer(fn, ms) { const id = next++; q.set(id, { fn, at: t + ms }); return id; },
    clearTimer(id) { q.delete(id); },
    advance(ms) {
      t += ms;
      for (const [id, e] of [...q]) if (e.at <= t) { q.delete(id); e.fn(); }
    },
    get pending() { return q.size; },
  };
}

/** Mock of the worker's /v1/state API behind a fetch-like function. */
export function mockWorkerFetch({ token = 'tok.abc' } = {}) {
  const s = { rev: 0, envelope: null, online: true, log: [] };
  const res = (status, body, headers = {}) => new Response(body === undefined ? null : JSON.stringify(body), { status, headers });
  s.fetch = async (url, init) => {
    s.log.push({ url, method: init.method, headers: init.headers, credentials: init.credentials });
    if (!s.online) throw new TypeError('network down');
    if (init.headers.authorization !== `Bearer ${token}`) return res(401, { error: { code: 'unauthorized' } });
    if (init.method === 'GET') return s.envelope ? res(200, s.envelope, { etag: `"${s.rev}"` }) : res(404, { error: { code: 'not_found' } });
    const m = /^"?(\d+)"?$/.exec(init.headers['if-match'] ?? '');
    if (!m) return res(428, { error: { code: 'precondition_required' } });
    if (Number(m[1]) !== s.rev) return res(409, { error: { code: 'conflict' }, rev: s.rev });
    s.envelope = JSON.parse(init.body); s.rev++;
    return res(200, { rev: s.rev }, { etag: `"${s.rev}"` });
  };
  return s;
}

export const RK_SAMPLE_PASS = 'correct horse battery staple';
