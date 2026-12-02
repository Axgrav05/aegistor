// License: TBD (see LICENSING.md)
import { createHandler } from '../src/index.js';
import { createMemoryStorage } from '../src/storage.js';
import { signToken } from '../src/auth.js';

export const SECRET = 'x'.repeat(40);
export const BASE = 'https://aegistor.test';
export const env = { TOKEN_SECRET: SECRET, ALLOWED_ORIGINS: 'https://app.example.com' };
export const b64 = (n) => 'A'.repeat(n);
export const envelope = (ct = 'Y2lwaGVy') => ({ v: 1, alg: 'A256GCM', iv: b64(16), ct });

export function setup(opts = {}, envOver = {}) {
  const storage = createMemoryStorage();
  const clock = { t: 1_700_000_000_000 };
  const events = [];
  const handle = createHandler({ storage: () => storage, now: () => clock.t, audit: (e) => events.push(e), ...opts });
  const e = { ...env, ...envOver };
  const token = async (sub = 'device-aaaa1', scope = 'admin', ttl = 600) =>
    signToken({ sub, scope, exp: Math.floor(clock.t / 1000) + ttl }, SECRET);
  const call = async (method, path, { body, headers = {}, tok } = {}) => {
    const t = tok === undefined ? await token() : tok;
    const h = { ...(t ? { authorization: `Bearer ${t}` } : {}), ...headers };
    const init = { method, headers: h };
    if (body !== undefined) init.body = typeof body === 'string' || body instanceof Uint8Array ? body : JSON.stringify(body);
    return handle(new Request(BASE + path, init), e);
  };
  return { call, storage, clock, events, token, handle, env: e };
}
