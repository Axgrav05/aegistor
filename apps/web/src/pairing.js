// SPDX-License-Identifier: Apache-2.0
// One-time pairing links. Pure logic; fetch, location and history are injected.
// A link is https://HOST/#pair=CODE. The fragment never reaches the server, logs or Referer.
// Pairing grants API access only. It carries NO key material: the device still needs the recovery key,
// passphrase or passkey to decrypt anything.

export const CODE_RE = /^[A-Za-z0-9_-]{43}$/;
const TOKEN_RE = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;

export class PairError extends Error {
  /** @param {'INVALID_LINK'|'USED_OR_EXPIRED'|'NETWORK'|'RATE_LIMITED'|'NOT_ADMIN'|'TOKEN_REJECTED'|'NOT_CONFIGURED'|'BAD_RESPONSE'} code */
  constructor(code, message) { super(message ?? code); this.name = 'PairError'; this.code = code; }
}

export const PAIR_MESSAGES = Object.freeze({
  pairing: 'Pairing this device...',
  paired: 'Paired. This device can now reach your Aegistor server. Pairing does not include your encryption keys: unlock with your recovery key, passphrase or passkey.',
  USED_OR_EXPIRED: 'This pairing link has expired or was already used. Ask for a new one: on a device that is already unlocked choose "Add a device", or re-run the installer.',
  INVALID_LINK: 'This pairing link is not valid. Ask for a new one: on a device that is already unlocked choose "Add a device", or re-run the installer.',
  NETWORK: 'Could not reach the server to pair. Check your connection, then reload this page with the same link (it has not been used up).',
  RATE_LIMITED: 'Too many attempts. Wait a minute, then reload this page with the same link.',
  NOT_CONFIGURED: 'This copy of the app is not connected to a server, so a pairing link cannot be used here.',
  BAD_RESPONSE: 'The server gave an unexpected answer. The link may have been used up; ask for a new one.',
  NOT_ADMIN: 'Adding a device needs an admin token. This device holds a limited token (from a pairing link). Use the admin token printed by the installer with --print-token.',
  TOKEN_REJECTED: 'The server rejected this device\'s token. It may have expired. Paste a fresh token or use a new pairing link.',
});
export const messageFor = (e) => PAIR_MESSAGES[e?.code] ?? PAIR_MESSAGES.BAD_RESPONSE;

/**
 * Reads a pairing code from a location hash like "#pair=CODE".
 * @param {string} hash
 * @returns {{present: false} | {present: true, code: string|null}}  code is null when the fragment is a malformed pair attempt
 */
export function parsePairFragment(hash) {
  if (typeof hash !== 'string' || !hash.startsWith('#')) return { present: false };
  const params = new URLSearchParams(hash.slice(1));
  if (!params.has('pair')) return { present: false };
  const code = params.get('pair');
  return { present: true, code: typeof code === 'string' && CODE_RE.test(code) ? code : null };
}

/** Removes the fragment from the address bar and history entry (no reload). Call BEFORE any await. */
export function stripFragment(loc, hist) {
  hist.replaceState(null, '', `${loc.pathname}${loc.search}`);
}

/** The shareable link. `appOrigin` must be the origin that serves this web app. */
export function buildPairLink(appOrigin, code) {
  const u = new URL(appOrigin);
  return `${u.origin}/#pair=${code}`;
}

/** UNVERIFIED peek at a token's claims, for UI hints only (the server is the authority). */
export function peekToken(token) {
  try {
    const p = String(token).split('.')[0].replace(/-/g, '+').replace(/_/g, '/');
    const claims = JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(p + '='.repeat((4 - (p.length % 4)) % 4)), (c) => c.charCodeAt(0))));
    return claims && typeof claims === 'object' ? claims : null;
  } catch { return null; }
}

const post = async (fetchFn, url, headers, body) => {
  try {
    return await fetchFn(url, { method: 'POST', cache: 'no-store', credentials: 'omit', referrerPolicy: 'no-referrer', headers: { 'content-type': 'application/json', ...headers }, body: JSON.stringify(body) });
  } catch { throw new PairError('NETWORK'); }
};

/**
 * Redeems a code for a short-lived bearer token. Returns {token, scope, role, device, expires}; the caller keeps the token in memory only.
 * @param {{fetchFn: Function, workerOrigin: string|null, code: string}} a
 */
export async function redeemPairCode({ fetchFn, workerOrigin, code }) {
  if (!workerOrigin) throw new PairError('NOT_CONFIGURED');
  if (typeof code !== 'string' || !CODE_RE.test(code)) throw new PairError('INVALID_LINK');
  const res = await post(fetchFn, `${workerOrigin}/v1/pair/redeem`, {}, { code });
  if (res.status === 429) throw new PairError('RATE_LIMITED');
  if (res.status === 401 || res.status === 403 || res.status === 404 || res.status === 410) throw new PairError('USED_OR_EXPIRED');
  if (!res.ok) throw new PairError('NETWORK');
  let b;
  try { b = await res.json(); } catch { throw new PairError('BAD_RESPONSE'); }
  if (!b || typeof b.token !== 'string' || !TOKEN_RE.test(b.token)) throw new PairError('BAD_RESPONSE');
  return { token: b.token, scope: b.scope, role: b.role, device: b.device, expires: b.expires };
}

/**
 * Asks the server for a new pairing code (admin token required) and builds the link.
 * @param {{fetchFn: Function, workerOrigin: string|null, appOrigin: string, token: string|null, scope?: 'ro'|'rw', ttlSeconds?: number}} a
 */
export async function createPairLink({ fetchFn, workerOrigin, appOrigin, token, scope = 'rw', ttlSeconds = 600 }) {
  if (!workerOrigin) throw new PairError('NOT_CONFIGURED');
  const claims = token ? peekToken(token) : null;
  if (!token || (claims && claims.scope !== 'admin')) throw new PairError('NOT_ADMIN');
  const res = await post(fetchFn, `${workerOrigin}/v1/pair`, { authorization: `Bearer ${token}` }, { scope, ttlSeconds });
  if (res.status === 403) throw new PairError('NOT_ADMIN');
  if (res.status === 401) throw new PairError('TOKEN_REJECTED');
  if (res.status === 429) throw new PairError('RATE_LIMITED');
  if (!res.ok) throw new PairError('NETWORK');
  let b;
  try { b = await res.json(); } catch { throw new PairError('BAD_RESPONSE'); }
  if (!b || typeof b.code !== 'string' || !CODE_RE.test(b.code) || !Number.isSafeInteger(b.expires)) throw new PairError('BAD_RESPONSE');
  return { link: buildPairLink(appOrigin, b.code), expires: b.expires, scope: b.scope };
}

/** "9:05" style countdown; "Expired" at or below zero. */
export function formatCountdown(expiresEpochS, nowMs) {
  const left = Math.ceil(expiresEpochS - nowMs / 1000);
  if (left <= 0) return 'Expired';
  return `${Math.floor(left / 60)}:${String(left % 60).padStart(2, '0')}`;
}
