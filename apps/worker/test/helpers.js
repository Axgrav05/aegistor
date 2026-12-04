// SPDX-License-Identifier: Apache-2.0
import { createHandler, stepupActionForPath } from '../src/index.js';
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
  const token = async (sub = 'device-aaaa1', scope = 'admin', ttl = 600, role) =>
    signToken({ sub, scope, ...(role ? { role } : {}), exp: Math.floor(clock.t / 1000) + ttl }, SECRET);
  /** Step-up token minted directly with the test secret (the real mint path is exercised in stepup.test.js). */
  const stepupToken = async (act, { sub = 'device-aaaa1', scope = 'admin', ttl = 300, role = 'user' } = {}) =>
    signToken({ sub, scope, role, stepup: true, act, exp: Math.floor(clock.t / 1000) + ttl }, SECRET);
  // Default `call` on a step-up-protected route behaves like the signed-in human: role "user" bearer plus a matching step-up token.
  // Pass `su: false` for a plain admin bearer, or `su: '<action>'` to force one.
  const call = async (method, path, { body, headers = {}, tok, su } = {}) => {
    const needed = stepupActionForPath(method, path.split('?')[0]) ?? null;
    const human = tok === undefined && su === undefined && needed;
    const t = tok === undefined ? (human ? await token('device-aaaa1', 'admin', 600, 'user') : await token()) : tok;
    const act = su === undefined ? (human ? needed : null) : su;
    const h = { ...(t ? { authorization: `Bearer ${t}` } : {}), ...(act ? { 'x-stepup-token': await stepupToken(act) } : {}), ...headers };
    const init = { method, headers: h };
    if (body !== undefined) init.body = typeof body === 'string' || body instanceof Uint8Array ? body : JSON.stringify(body);
    return handle(new Request(BASE + path, init), e);
  };
  return { call, storage, clock, events, token, stepupToken, handle, env: e };
}
