// SPDX-License-Identifier: Apache-2.0
// Human step-up with a passkey (locked decision 1). Pure logic; fetch and navigator.credentials are injected.
// Flow: ask the worker for a single-use challenge for ONE action, run a WebAuthn assertion with userVerification
// 'required', send it back, receive a 5 minute step-up token. The token lives in memory only (never storage, URL or logs).
// NOT verified against a real browser or authenticator: see README.
import { toB64u, fromB64u } from '../../../packages/passkey-unlock/src/index.js';

export const STEPUP_ACTIONS = Object.freeze(['delete', 'export', 'key_change', 'agent_permission']);
export const STEPUP_IDS_KEY = 'aegistor.stepup.ids'; // credential ids only (public identifiers, not secrets)
export const STEPUP_HEADER = 'X-Stepup-Token';
const BIND_RE = /^[0-9a-f]{64}$/; // SHA-256 hex of the exact request being confirmed (the MCP bridge's requestDigest)
const CHALLENGE_RE = /^[A-Za-z0-9_-]{43}$/;
const TOKEN_RE = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;
const MAX_IDS = 20;

export class StepUpError extends Error {
  /** @param {'NOT_CONFIGURED'|'NO_TOKEN'|'BAD_ACTION'|'NOT_ENROLLED'|'NOT_ALLOWED'|'CANCELLED'|'DENIED'|'RATE_LIMITED'|'NETWORK'|'BAD_RESPONSE'|'UNSUPPORTED'|'NOT_ADMIN'|'TOKEN_REJECTED'} code */
  constructor(code, message) { super(message ?? code); this.name = 'StepUpError'; this.code = code; }
}

export const STEPUP_MESSAGES = Object.freeze({
  idle: 'Sensitive actions need you to confirm with your passkey.',
  confirming: 'Confirm with your passkey (check the browser or device prompt)...',
  confirmed: 'Confirmed. This confirmation works for one kind of action and expires in 5 minutes.',
  NOT_ENROLLED: 'Step-up is not enabled yet. Choose "Enable step-up passkey" first.',
  NOT_CONFIGURED: 'This copy of the app is not connected to a server, so there is nothing to confirm.',
  NO_TOKEN: 'No server token on this device. Pair this device or paste a token first.',
  CANCELLED: 'Passkey confirmation was cancelled or timed out. Nothing was changed.',
  DENIED: 'The server did not accept that confirmation. Nothing was changed. Try again.',
  NOT_ALLOWED: 'This device is not allowed to confirm sensitive actions.',
  NOT_ADMIN: 'Enabling step-up needs the admin token printed by the installer.',
  RATE_LIMITED: 'Too many attempts. Wait a minute and try again.',
  NETWORK: 'Could not reach the server. Check your connection and try again.',
  UNSUPPORTED: 'This browser or passkey does not support step-up (ES256 public key access is required).',
  BAD_RESPONSE: 'The server gave an unexpected answer. Nothing was changed.',
  TOKEN_REJECTED: 'The server rejected this device\'s token. It may have expired.',
  BAD_ACTION: 'Unknown action.',
  BAD_BIND: 'That confirmation was not tied to a valid request. Nothing was changed.',
  enabled: 'Step-up passkey enabled.',
});
export const stepUpMessage = (e) => STEPUP_MESSAGES[e?.code] ?? STEPUP_MESSAGES.BAD_RESPONSE;

const post = async (fetchFn, url, headers, body) => {
  try {
    return await fetchFn(url, { method: 'POST', cache: 'no-store', credentials: 'omit', referrerPolicy: 'no-referrer', headers: { 'content-type': 'application/json', ...headers }, body: JSON.stringify(body) });
  } catch { throw new StepUpError('NETWORK'); }
};
const readJson = async (res) => { try { return await res.json(); } catch { throw new StepUpError('BAD_RESPONSE'); } };

/** Pure: WebAuthn get() options. userVerification is ALWAYS 'required'. */
export function buildAssertionOptions({ challenge, rpId, credentialIds }) {
  if (typeof challenge !== 'string' || !CHALLENGE_RE.test(challenge)) throw new StepUpError('BAD_RESPONSE');
  if (typeof rpId !== 'string' || !rpId) throw new StepUpError('NOT_CONFIGURED');
  if (!Array.isArray(credentialIds) || credentialIds.length === 0 || credentialIds.length > MAX_IDS) throw new StepUpError('NOT_ENROLLED');
  let allow;
  try { allow = credentialIds.map((id) => ({ type: 'public-key', id: fromB64u(id) })); } catch { throw new StepUpError('BAD_RESPONSE'); }
  return { publicKey: { challenge: fromB64u(challenge, 32), rpId, allowCredentials: allow, userVerification: 'required', timeout: 60000 } };
}

/**
 * Obtains a step-up token for ONE action.
 * @param {{fetchFn: Function, workerOrigin: string|null, token: string|null, credentials: {get: Function}|undefined, rpId: string,
 *   action: string, credentialIds?: string[]}} a
 * @returns {Promise<{token: string, action: string, expires: number}>} throws StepUpError
 */
export async function requestStepUp({ fetchFn, workerOrigin, token, credentials, rpId, action, bind, credentialIds = [] }) {
  if (!workerOrigin) throw new StepUpError('NOT_CONFIGURED');
  if (bind !== undefined && (typeof bind !== 'string' || !BIND_RE.test(bind))) throw new StepUpError('BAD_BIND');
  if (!token) throw new StepUpError('NO_TOKEN');
  if (!STEPUP_ACTIONS.includes(action)) throw new StepUpError('BAD_ACTION');
  if (!credentials || typeof credentials.get !== 'function') throw new StepUpError('UNSUPPORTED');
  const auth = { authorization: `Bearer ${token}` };

  const cres = await post(fetchFn, `${workerOrigin}/v1/stepup/challenge`, auth, bind === undefined ? { action } : { action, bind });
  if (cres.status === 409) throw new StepUpError('NOT_ENROLLED');
  if (cres.status === 403) throw new StepUpError('NOT_ALLOWED');
  if (cres.status === 401) throw new StepUpError('TOKEN_REJECTED');
  if (cres.status === 429) throw new StepUpError('RATE_LIMITED');
  if (!cres.ok) throw new StepUpError('NETWORK');
  const ch = await readJson(cres);
  if (!ch || typeof ch.challenge !== 'string' || ch.action !== action || ch.bind !== bind) throw new StepUpError('BAD_RESPONSE');
  // Prefer the ids this device stored; otherwise the server's list of enrolled credentials.
  const ids = credentialIds.length > 0 ? credentialIds : Array.isArray(ch.allowCredentials) ? ch.allowCredentials : [];
  const options = buildAssertionOptions({ challenge: ch.challenge, rpId, credentialIds: ids });

  let a;
  try { a = await credentials.get(options); } catch { throw new StepUpError('CANCELLED'); }
  let body;
  try {
    body = {
      credentialId: toB64u(new Uint8Array(a.rawId)),
      clientDataJSON: toB64u(new Uint8Array(a.response.clientDataJSON)),
      authenticatorData: toB64u(new Uint8Array(a.response.authenticatorData)),
      signature: toB64u(new Uint8Array(a.response.signature)),
    };
  } catch { throw new StepUpError('BAD_RESPONSE'); }

  const vres = await post(fetchFn, `${workerOrigin}/v1/stepup/verify`, auth, body);
  if (vres.status === 401) throw new StepUpError('DENIED'); // NOT TOKEN_REJECTED: the worker answers every verify failure with 401
  if (vres.status === 403) throw new StepUpError('NOT_ALLOWED');
  if (vres.status === 429) throw new StepUpError('RATE_LIMITED');
  if (!vres.ok) throw new StepUpError('NETWORK');
  const r = await readJson(vres);
  if (!r || typeof r.token !== 'string' || !TOKEN_RE.test(r.token) || r.action !== action || r.bind !== bind || !Number.isSafeInteger(r.expires)) throw new StepUpError('BAD_RESPONSE');
  return { token: r.token, action, expires: r.expires, ...(bind !== undefined ? { bind } : {}) };
}

/**
 * Asks the server to CONSUME a request-bound step-up token: it must have been minted for exactly this action and request
 * digest, and it works once. Resolves on success; throws StepUpError (DENIED for any mismatch, replay or expiry).
 */
export async function consumeStepUp({ fetchFn, workerOrigin, token, stepupToken, action, bind }) {
  if (!workerOrigin) throw new StepUpError('NOT_CONFIGURED');
  if (!token) throw new StepUpError('NO_TOKEN');
  if (!STEPUP_ACTIONS.includes(action)) throw new StepUpError('BAD_ACTION');
  if (typeof bind !== 'string' || !BIND_RE.test(bind)) throw new StepUpError('BAD_BIND');
  if (typeof stepupToken !== 'string' || !TOKEN_RE.test(stepupToken)) throw new StepUpError('BAD_RESPONSE');
  const res = await post(fetchFn, `${workerOrigin}/v1/stepup/consume`, { authorization: `Bearer ${token}`, [STEPUP_HEADER.toLowerCase()]: stepupToken }, { action, bind });
  if (res.status === 401) throw new StepUpError('DENIED');
  if (res.status === 403) throw new StepUpError('NOT_ALLOWED');
  if (res.status === 429) throw new StepUpError('RATE_LIMITED');
  if (!res.ok) throw new StepUpError('NETWORK');
  const r = await readJson(res);
  if (!r || r.consumed !== true || r.action !== action || r.bind !== bind) throw new StepUpError('BAD_RESPONSE');
  return true;
}

/**
 * Creates a dedicated ES256 passkey for step-up (userVerification required, no attestation) and returns its public parts.
 * @returns {Promise<{credentialId: string, publicKey: string}>} throws StepUpError
 */
export async function createStepUpCredential({ credentials, rpId, userId = 'aegistor-stepup', userName = 'Aegistor step-up', random = (n) => crypto.getRandomValues(new Uint8Array(n)) }) {
  if (!credentials || typeof credentials.create !== 'function') throw new StepUpError('UNSUPPORTED');
  let c;
  try {
    c = await credentials.create({ publicKey: {
      rp: { id: rpId, name: 'Aegistor' },
      user: { id: new TextEncoder().encode(userId).slice(0, 64), name: userName, displayName: userName },
      challenge: random(32), // attestation is 'none' and not verified; the worker trusts the admin-authenticated registration
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
      authenticatorSelection: { residentKey: 'preferred', userVerification: 'required' },
      attestation: 'none', timeout: 120000,
    } });
  } catch { throw new StepUpError('CANCELLED'); }
  try {
    if (c.response.getPublicKeyAlgorithm?.() !== -7) throw new Error('alg');
    const pk = c.response.getPublicKey?.();
    if (!pk) throw new Error('no key');
    return { credentialId: toB64u(new Uint8Array(c.rawId)), publicKey: toB64u(new Uint8Array(pk)) };
  } catch { throw new StepUpError('UNSUPPORTED'); }
}

/** Registers a credential's PUBLIC key with the worker (admin token, role user). The first registration needs no step-up. */
export async function registerStepUpCredential({ fetchFn, workerOrigin, token, credentialId, publicKey, stepupToken }) {
  if (!workerOrigin) throw new StepUpError('NOT_CONFIGURED');
  if (!token) throw new StepUpError('NO_TOKEN');
  const headers = { authorization: `Bearer ${token}`, ...(stepupToken ? { [STEPUP_HEADER]: stepupToken } : {}) };
  const res = await post(fetchFn, `${workerOrigin}/v1/stepup/credential`, headers, { credentialId, publicKey });
  if (res.status === 401) throw new StepUpError('TOKEN_REJECTED');
  if (res.status === 403) {
    let code = null;
    try { code = (await res.json())?.error?.code; } catch { /* ignore */ }
    throw new StepUpError(code === 'stepup_required' ? 'DENIED' : 'NOT_ADMIN');
  }
  if (res.status === 429) throw new StepUpError('RATE_LIMITED');
  if (!res.ok) throw new StepUpError('NETWORK');
  return { credentialId };
}

/** Parses the locally stored id list (ids only). Malformed storage yields []. */
export function parseStoredIds(raw) {
  try {
    const v = JSON.parse(raw);
    return Array.isArray(v) ? v.filter((x) => { try { fromB64u(x); return true; } catch { return false; } }).slice(0, MAX_IDS) : [];
  } catch { return []; }
}

/** "m:ss" style helper for the confirmation expiry. */
export const stepUpLeft = (expiresEpochS, nowMs) => Math.max(0, Math.ceil(expiresEpochS - nowMs / 1000));
