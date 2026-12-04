// License: TBD (see LICENSING.md)

/**
 * Pluggable auth: `verifyToken(request, env, deps) => Promise<{device, scope}|null>`.
 * Default: short-lived HMAC-SHA256 bearer token `<b64url(payload)>.<b64url(sig)>`,
 * payload = {sub: deviceId, exp, scope: 'ro'|'rw'|'admin', aud, iss, kid, role?}.
 * `role` (optional): "user" marks a token minted for the signed-in human's device; anything else or absent = "agent".
 * Only role "user" (with no Signature headers) is classified as a human user by the default isUser.
 * Tokens are minted out of band (installer/CLI holding the secret) via signToken.
 *
 * Secrets: `TOKEN_SECRETS` (JSON object string or object, kid -> secret) enables rotation: add the
 * new kid, mint with it, remove the old kid after tokens expire. `TOKEN_SECRET` alone is kid "default".
 * `TOKEN_AUD` / `TOKEN_ISS` (default "aegistor") must equal the token's aud / iss.
 *
 * Revocation: the default check is a storage read. On KV that is eventually consistent, so keep
 * lifetimes short (default 15 min, hard cap 24 h) and keep production revocation state in
 * D1 (or a Durable Object).
 * @typedef {{device: string, scope: 'ro'|'rw'|'admin', role?: 'user'|'agent'}} Principal
 */

export const MAX_TOKEN_LIFETIME_S = 24 * 3600;
export const DEFAULT_TOKEN_LIFETIME_S = 15 * 60;
const SCOPES = ['ro', 'rw', 'admin'];
const KID_RE = /^[A-Za-z0-9_.-]{1,32}$/;
const te = new TextEncoder();

const b64u = (bytes) => {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
};
/** Strict: only canonical unpadded base64url (re-encoding must reproduce the input exactly). */
const unb64u = (s) => {
  if (!/^[A-Za-z0-9_-]*$/.test(s) || s.length % 4 === 1) throw new Error('b64');
  const p = s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s.length % 4)) % 4);
  const out = Uint8Array.from(atob(p), (c) => c.charCodeAt(0));
  if (b64u(out) !== s) throw new Error('b64 non-canonical');
  return out;
};

async function hmacKey(secret, usage) {
  if (typeof secret !== 'string' || secret.length < 32) throw new Error('token secret missing or too short');
  return crypto.subtle.importKey('raw', te.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, [usage]);
}

/** @returns {Record<string,string>} kid -> secret; throws on misconfiguration. */
function loadSecrets(env) {
  const out = Object.create(null);
  let m = env.TOKEN_SECRETS;
  if (typeof m === 'string' && m !== '') { try { m = JSON.parse(m); } catch { throw new Error('TOKEN_SECRETS invalid'); } }
  if (m && typeof m === 'object') {
    for (const [k, v] of Object.entries(m)) {
      if (!KID_RE.test(k) || typeof v !== 'string' || v.length < 32) throw new Error('TOKEN_SECRETS entry invalid');
      out[k] = v;
    }
  }
  if (env.TOKEN_SECRET !== undefined && !('default' in out)) {
    if (typeof env.TOKEN_SECRET !== 'string' || env.TOKEN_SECRET.length < 32) throw new Error('TOKEN_SECRET too short');
    out.default = env.TOKEN_SECRET;
  }
  if (Object.keys(out).length === 0) throw new Error('no token secret configured');
  return out;
}

/**
 * @param {{sub: string, scope: string, role?: 'user'|'agent', exp?: number, aud?: string, iss?: string, kid?: string}} claims
 * @param {string} secret exp defaults to now + 15 min
 */
export async function signToken(claims, secret) {
  const exp = claims.exp ?? Math.floor(Date.now() / 1000) + DEFAULT_TOKEN_LIFETIME_S;
  const payload = b64u(te.encode(JSON.stringify({
    sub: claims.sub, scope: claims.scope, ...(claims.role !== undefined ? { role: claims.role } : {}), exp, aud: claims.aud ?? 'aegistor', iss: claims.iss ?? 'aegistor', kid: claims.kid ?? 'default',
  })));
  const sig = await crypto.subtle.sign('HMAC', await hmacKey(secret, 'sign'), te.encode(payload));
  return `${payload}.${b64u(new Uint8Array(sig))}`;
}

/** @type {(request: Request, env: Record<string,any>, deps: {storage: import('./storage.js').Storage, now: () => number}) => Promise<Principal|null>} */
export async function verifyToken(request, env, deps) {
  const m = /^Bearer ([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)$/.exec(request.headers.get('authorization') || '');
  if (!m) return null;
  const secrets = loadSecrets(env); // throws on misconfig -> generic 500
  const [payloadB64, sigB64] = m[1].split('.');
  let sig; let c;
  try {
    sig = unb64u(sigB64);
    c = JSON.parse(new TextDecoder().decode(unb64u(payloadB64)));
  } catch { return null; }
  if (!c || typeof c.kid !== 'string' || !Object.hasOwn(secrets, c.kid)) return null;
  const key = await hmacKey(secrets[c.kid], 'verify');
  // WebCrypto verify is constant-time with respect to the MAC comparison.
  const ok = await crypto.subtle.verify('HMAC', key, sig, te.encode(payloadB64));
  if (!ok) return null;
  if (c.aud !== (env.TOKEN_AUD ?? 'aegistor') || c.iss !== (env.TOKEN_ISS ?? 'aegistor')) return null;
  const now = Math.floor(deps.now() / 1000);
  if (typeof c.sub !== 'string' || !/^[A-Za-z0-9_-]{8,64}$/.test(c.sub)) return null;
  if (!SCOPES.includes(c.scope) || !Number.isInteger(c.exp)) return null;
  const cap = Math.min(MAX_TOKEN_LIFETIME_S, Number(env.MAX_TOKEN_LIFETIME_SECONDS) > 0 ? Number(env.MAX_TOKEN_LIFETIME_SECONDS) : MAX_TOKEN_LIFETIME_S);
  if (c.exp <= now || c.exp > now + cap) return null; // expired, or not short-lived
  if (await deps.storage.get(`revoked/${c.sub}`)) return null; // revocation list
  return { device: c.sub, scope: c.scope, role: c.role === 'user' ? 'user' : 'agent' };
}

/** Lifetime of a token minted by pairing redemption; same policy as the installer's first token (under the 24 h cap). */
export const PAIRED_TOKEN_LIFETIME_S = 23 * 3600;

/**
 * Mints a token with the deployment's own secret (used by pairing redemption). kid: env.TOKEN_MINT_KID if set,
 * else the LAST kid listed in TOKEN_SECRETS (rotation: append the new kid), else "default". Throws on misconfiguration.
 * @param {Record<string,any>} env @param {{sub: string, scope: 'ro'|'rw'|'admin', role?: 'user'|'agent', exp: number}} claims
 */
export async function mintToken(env, claims) {
  const secrets = loadSecrets(env);
  const kids = Object.keys(secrets);
  const kid = env.TOKEN_MINT_KID !== undefined && env.TOKEN_MINT_KID !== '' ? String(env.TOKEN_MINT_KID) : kids[kids.length - 1];
  if (!Object.hasOwn(secrets, kid)) throw new Error('TOKEN_MINT_KID unknown');
  return signToken({ ...claims, kid, aud: env.TOKEN_AUD ?? 'aegistor', iss: env.TOKEN_ISS ?? 'aegistor' }, secrets[kid]);
}
