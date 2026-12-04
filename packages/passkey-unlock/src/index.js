// SPDX-License-Identifier: Apache-2.0
/**
 * @aegistor/passkey-unlock: pure logic around WebAuthn + PRF. No DOM access;
 * the caller injects a `navigator.credentials`-like object.
 */

const enc = new TextEncoder();
const KEK_DOMAIN = 'aegistor/passkey-prf/kek/v1';
export const MIN_PRF_BYTES = 32;
/** Input caps, checked before any copy/decode. WebAuthn credential ids are <= 1023 bytes. */
const MAX_BIN_BYTES = 1024;
const MAX_CRED_ID_BYTES = 1023;
const MAX_STR_CHARS = 1024;
const MAX_CREDENTIALS = 256;

export class PasskeyError extends Error {
  /** @param {string} code @param {string} message */
  constructor(code, message) {
    super(message);
    this.name = 'PasskeyError';
    this.code = code;
  }
}

/** Accepts Uint8Array / ArrayBuffer / view; returns a fresh Uint8Array copy. */
function toBytes(v, what, max = MAX_BIN_BYTES) {
  const isBin = v instanceof Uint8Array || v instanceof ArrayBuffer || ArrayBuffer.isView(v);
  if (!isBin) throw new PasskeyError('INVALID_INPUT', `${what} must be binary`);
  if (v.byteLength > max) throw new PasskeyError('INVALID_INPUT', `${what} too large`);
  if (v instanceof Uint8Array) return new Uint8Array(v);
  if (v instanceof ArrayBuffer) return new Uint8Array(v.slice(0));
  return new Uint8Array(v.buffer.slice(v.byteOffset, v.byteOffset + v.byteLength));
}
/** Constant (all bytes equal, incl. all-zero) output is not a real PRF evaluation. */
function isDegenerate(b) {
  for (let i = 1; i < b.length; i++) if (b[i] !== b[0]) return false;
  return b.length > 0;
}
function reqStr(v, what) {
  if (typeof v !== 'string' || !v || v.length > MAX_STR_CHARS) throw new PasskeyError('INVALID_INPUT', `${what} must be a non-empty string (<= ${MAX_STR_CHARS} chars)`);
  return v;
}
function reqSalt(v) {
  const s = toBytes(v, 'prfSalt');
  if (s.length !== 32) throw new PasskeyError('INVALID_INPUT', 'prfSalt must be 32 bytes');
  return s;
}
function reqChallenge(v) {
  const c = toBytes(v, 'challenge');
  if (c.length < 16) throw new PasskeyError('INVALID_INPUT', 'challenge must be >= 16 bytes');
  return c;
}

/** COSE algorithm ids: ES256, EdDSA, RS256. */
export const PUB_KEY_CRED_PARAMS = Object.freeze([
  { type: 'public-key', alg: -7 },
  { type: 'public-key', alg: -8 },
  { type: 'public-key', alg: -257 },
]);

/**
 * @param {{rpId: string, rpName: string, userId: Uint8Array, userName: string, challenge: Uint8Array, prfSalt: Uint8Array, excludeCredentialIds?: Uint8Array[]}} a
 */
export function buildCreateOptions({ rpId, rpName, userId, userName, challenge, prfSalt, excludeCredentialIds = [] }) {
  if (!Array.isArray(excludeCredentialIds) || excludeCredentialIds.length > MAX_CREDENTIALS) throw new PasskeyError('INVALID_INPUT', 'excludeCredentialIds invalid');
  const uid = toBytes(userId, 'userId');
  if (uid.length < 1 || uid.length > 64) throw new PasskeyError('INVALID_INPUT', 'userId must be 1..64 bytes');
  return {
    publicKey: {
      rp: { id: reqStr(rpId, 'rpId'), name: reqStr(rpName, 'rpName') },
      user: { id: uid, name: reqStr(userName, 'userName'), displayName: userName },
      challenge: reqChallenge(challenge),
      pubKeyCredParams: PUB_KEY_CRED_PARAMS.map((p) => ({ ...p })),
      excludeCredentials: excludeCredentialIds.map((id) => ({ type: 'public-key', id: toBytes(id, 'credentialId') })),
      authenticatorSelection: { residentKey: 'preferred', userVerification: 'required' },
      attestation: 'none',
      timeout: 120000,
      extensions: { prf: { eval: { first: reqSalt(prfSalt) } } },
    },
  };
}

/**
 * @param {{rpId: string, credentialIds: Array<Uint8Array|{id: Uint8Array, transports?: string[]}>, challenge: Uint8Array, prfSalt: Uint8Array}} a
 */
export function buildGetOptions({ rpId, credentialIds, challenge, prfSalt }) {
  if (!Array.isArray(credentialIds) || credentialIds.length === 0 || credentialIds.length > MAX_CREDENTIALS) throw new PasskeyError('INVALID_INPUT', 'credentialIds required');
  return {
    publicKey: {
      rpId: reqStr(rpId, 'rpId'),
      challenge: reqChallenge(challenge),
      allowCredentials: credentialIds.map((c) => {
        const isObj = c && typeof c === 'object' && !(c instanceof Uint8Array) && !(c instanceof ArrayBuffer) && !ArrayBuffer.isView(c) && 'id' in c;
        const d = { type: 'public-key', id: toBytes(isObj ? c.id : c, 'credentialId') };
        if (isObj && Array.isArray(c.transports)) d.transports = [...c.transports];
        return d;
      }),
      userVerification: 'required',
      timeout: 120000,
      extensions: { prf: { eval: { first: reqSalt(prfSalt) } } },
    },
  };
}

/**
 * Inspect a create() result.
 * supported: authenticator/browser supports PRF (enabled flag or a result present).
 * evaluatedAtCreate: PRF output came back at creation. If supported but not
 * evaluated, caller must run an assertion (get) to obtain output.
 * @param {{getClientExtensionResults?: () => any}} createResult
 * @returns {{supported: boolean, evaluatedAtCreate: boolean, needsAssertion: boolean, prfFirst?: Uint8Array}}
 */
export function detectPrfSupport(createResult) {
  const ext = typeof createResult?.getClientExtensionResults === 'function' ? createResult.getClientExtensionResults() : undefined;
  const prf = ext?.prf;
  if (!prf || typeof prf !== 'object') return { supported: false, evaluatedAtCreate: false, needsAssertion: false };
  const first = prf.results?.first;
  if (first != null) {
    const bytes = toBytes(first, 'prf output');
    if (isDegenerate(bytes)) { bytes.fill(0); return { supported: false, evaluatedAtCreate: false, needsAssertion: false }; }
    return { supported: true, evaluatedAtCreate: true, needsAssertion: false, prfFirst: bytes };
  }
  const supported = prf.enabled === true;
  return { supported, evaluatedAtCreate: false, needsAssertion: supported };
}

/** Extract PRF first output from a get() result, or undefined. Throws PRF_INVALID on an all-zero/constant output. */
export function prfFromAssertion(getResult) {
  const first = getResult?.getClientExtensionResults?.()?.prf?.results?.first;
  if (first == null) return undefined;
  const bytes = toBytes(first, 'prf output');
  if (isDegenerate(bytes)) { bytes.fill(0); throw new PasskeyError('PRF_INVALID', 'degenerate PRF output'); }
  return bytes;
}

/**
 * Enroll: create a credential and obtain PRF output (re-evaluating via get if needed).
 * @param {{credentials: {create: Function, get: Function}, rpId: string, rpName: string, userId: Uint8Array, userName: string,
 *   challenge: Uint8Array, getChallenge: Uint8Array, prfSalt: Uint8Array}} a
 * @returns {Promise<{supported: boolean, credentialId: Uint8Array, transports: string[], prfFirst?: Uint8Array, publicKey?: Uint8Array}>}
 *   publicKey (SPKI DER, only when the credential is ES256 and the browser exposes getPublicKey) is for registering the credential
 *   with the worker's step-up verifier. It is a PUBLIC key, not secret.
 */
export async function enrollPasskey({ credentials, rpId, rpName, userId, userName, challenge, getChallenge, prfSalt }) {
  const created = await credentials.create(buildCreateOptions({ rpId, rpName, userId, userName, challenge, prfSalt }));
  if (!created?.rawId) throw new PasskeyError('ENROLL_FAILED', 'enrollment failed');
  const credentialId = toBytes(created.rawId, 'rawId', MAX_CRED_ID_BYTES);
  const transports = typeof created.response?.getTransports === 'function' ? [...created.response.getTransports()] : [];
  let publicKey;
  try {
    const pk = created.response?.getPublicKey?.();
    if (pk != null && created.response?.getPublicKeyAlgorithm?.() === -7) publicKey = toBytes(pk, 'publicKey', 256);
  } catch { publicKey = undefined; }
  const extra = publicKey ? { publicKey } : {};
  const d = detectPrfSupport(created);
  if (!d.supported) return { supported: false, credentialId, transports, ...extra };
  if (d.evaluatedAtCreate) return { supported: true, credentialId, transports, prfFirst: d.prfFirst, ...extra };
  const asserted = await credentials.get(buildGetOptions({ rpId, credentialIds: [{ id: credentialId, transports }], challenge: getChallenge, prfSalt }));
  let prfFirst;
  try { prfFirst = prfFromAssertion(asserted); } catch (e) { if (e?.code !== 'PRF_INVALID') throw e; }
  if (!prfFirst) return { supported: false, credentialId, transports, ...extra };
  return { supported: true, credentialId, transports, prfFirst, ...extra };
}

/**
 * HKDF-SHA256 over PRF output -> 32-byte KEK, domain-separated by purpose and credential.
 * @param {Uint8Array} prfFirstBytes
 * @param {{credentialId: Uint8Array, purpose: string}} o
 * @returns {Promise<Uint8Array>}
 */
export async function deriveKekFromPrf(prfFirstBytes, { credentialId, purpose }) {
  const prf = toBytes(prfFirstBytes, 'prf output');
  try {
    if (prf.length < MIN_PRF_BYTES) throw new PasskeyError('PRF_TOO_SHORT', 'PRF output too short');
    if (isDegenerate(prf)) throw new PasskeyError('PRF_INVALID', 'degenerate PRF output');
    return await deriveFromPrf(prf, credentialId, purpose);
  } finally { prf.fill(0); }
}

async function deriveFromPrf(prf, credentialId, purpose) {
  const cid = toBytes(credentialId, 'credentialId', MAX_CRED_ID_BYTES);
  const p = enc.encode(reqStr(purpose, 'purpose'));
  const d = enc.encode(KEK_DOMAIN);
  // length-prefixed info avoids ambiguity between purpose and credentialId
  const info = new Uint8Array(1 + d.length + 2 + p.length + cid.length);
  let o = 0;
  info[o++] = d.length; info.set(d, o); o += d.length;
  info[o++] = p.length >> 8; info[o++] = p.length & 255; info.set(p, o); o += p.length;
  info.set(cid, o);
  const k = await crypto.subtle.importKey('raw', prf, 'HKDF', false, ['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info }, k, 256));
}

/* ---------------- enrollment records ---------------- */

/**
 * @typedef {{credentialId: string, label: string, createdAt: string, prfSalt: string,
 *   transports: string[], deviceBound?: boolean, wrappedDekRef?: string, revoked?: boolean, revokedAt?: string}} Enrollment
 *   wrappedDekRef is absent once revoked.
 *   credentialId / prfSalt are base64url strings so records are JSON-safe.
 * @typedef {{enrollments: Enrollment[], hasRecoveryWrapping: boolean}} EnrollmentState
 * hasRecoveryWrapping: a recovery-key (or passphrase) wrapping of the DEK exists
 * independently of passkeys.
 */

export function toB64u(bytes) {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
/** Strict canonical base64url decode (same algorithm as crypto-core). Throws PasskeyError, never a DOMException. */
export function fromB64u(str, maxBytes = MAX_CRED_ID_BYTES) {
  if (typeof str !== 'string' || str.length === 0 || str.length > Math.ceil((maxBytes * 4) / 3) + 4
    || !/^[A-Za-z0-9_-]*$/.test(str) || str.length % 4 === 1) {
    throw new PasskeyError('INVALID_INPUT', 'malformed base64url');
  }
  let bin;
  try { bin = atob(str.replace(/-/g, '+').replace(/_/g, '/')); } catch { throw new PasskeyError('INVALID_INPUT', 'malformed base64url'); }
  const out = Uint8Array.from(bin, (c) => c.charCodeAt(0));
  if (toB64u(out) !== str) throw new PasskeyError('INVALID_INPUT', 'non-canonical base64url');
  return out;
}
/** Canonical base64url id from a string (validated strictly) or binary. */
function canonId(v, what = 'credentialId') {
  if (typeof v === 'string') { if (!v) throw new PasskeyError('INVALID_INPUT', `${what} required`); return toB64u(fromB64u(v)); }
  const b = toBytes(v, what, MAX_CRED_ID_BYTES);
  if (b.length === 0) throw new PasskeyError('INVALID_INPUT', `${what} required`);
  return toB64u(b);
}

/** @param {{hasRecoveryWrapping?: boolean}} [o] @returns {EnrollmentState} */
export function createEnrollmentState({ hasRecoveryWrapping = false } = {}) {
  return { enrollments: [], hasRecoveryWrapping };
}

/**
 * @param {{credentialId: Uint8Array|string, label: string, prfSalt: Uint8Array|string, transports?: string[],
 *   deviceBound?: boolean, wrappedDekRef: string, createdAt?: Date}} a
 * @returns {Enrollment}
 */
export function makeEnrollment(a) {
  const e = {
    credentialId: canonId(a.credentialId),
    label: reqStr(a.label, 'label'),
    createdAt: (a.createdAt ?? new Date()).toISOString(),
    prfSalt: toB64u(reqSalt(typeof a.prfSalt === 'string' ? fromB64u(a.prfSalt, 32) : a.prfSalt)),
    transports: Array.isArray(a.transports) ? a.transports.filter((t) => typeof t === 'string').slice(0, 16) : [],
    wrappedDekRef: reqStr(a.wrappedDekRef, 'wrappedDekRef'),
  };
  if (a.deviceBound !== undefined) e.deviceBound = !!a.deviceBound;
  return e;
}

/** Active = not revoked AND still has a DEK wrapping reference (an enrollment without one cannot unlock anything). */
const isActive = (e) => !e.revokedAt && e.revoked !== true && typeof e.wrappedDekRef === 'string' && e.wrappedDekRef !== '';
const active = (s) => s.enrollments.filter(isActive);
const sameId = (e, canon) => { try { return canonId(e.credentialId) === canon; } catch { return false; } };

/** @param {EnrollmentState} s @param {Enrollment} e @returns {EnrollmentState} (new state) */
export function addEnrollment(s, e) {
  const canon = canonId(e?.credentialId);
  if (s.enrollments.some((x) => sameId(x, canon))) throw new PasskeyError('DUPLICATE', 'credential already enrolled');
  return { ...s, enrollments: [...s.enrollments, { ...e, credentialId: canon }] };
}

function guardedChange(s, credentialId, change) {
  const canon = canonId(credentialId);
  if (!s.enrollments.some((e) => sameId(e, canon))) throw new PasskeyError('NOT_FOUND', 'credential not enrolled');
  // `change` acts on EVERY entry with this canonical id (no first-match/all-match mismatch).
  const next = s.enrollments.flatMap((e) => (sameId(e, canon) ? change(e) : [e]));
  if (active(s).length > 0 && next.filter(isActive).length === 0 && !s.hasRecoveryWrapping) {
    throw new PasskeyError('LAST_UNLOCK_METHOD', 'refusing to remove the last unlock method without a recovery wrapping');
  }
  return { ...s, enrollments: next };
}

/** Remove an enrollment. Refuses if no active enrollment would remain and no recovery wrapping exists. */
export function removeEnrollment(s, credentialId) {
  return guardedChange(s, credentialId, () => []);
}

/**
 * Mark revoked (kept for audit; not offered at unlock) and DROP its wrappedDekRef. Same last-method guard.
 * This is only local bookkeeping: real revocation also needs the server to delete the wrapping and the client to
 * rotate the DEK (crypto-core rotateDek); see README.
 */
export function revokeEnrollment(s, credentialId, at = new Date()) {
  return guardedChange(s, credentialId, (e) => {
    if (!isActive(e)) return [e];
    const { wrappedDekRef: _drop, ...rest } = e;
    return [{ ...rest, revoked: true, revokedAt: at.toISOString() }];
  });
}

/** Active (non-revoked) enrollments, as inputs for buildGetOptions. */
export function activeCredentials(s) {
  return active(s).map((e) => ({ id: fromB64u(e.credentialId), transports: e.transports }));
}

/* ---------------- fallback orchestrator ---------------- */

export class UnlockError extends Error {
  /** @param {string[]} attempted method types tried (no failure detail) */
  constructor(attempted) {
    super('unlock failed');
    this.name = 'UnlockError';
    this.code = 'UNLOCK_FAILED';
    this.attempted = attempted;
  }
}

/**
 * Try methods in order. Each method: {type: 'passkey'|'recovery'|'passphrase', run: () => Promise<Uint8Array(32)>}.
 * verify(kek, method) -> Promise<boolean> is REQUIRED (e.g. try unwrapping the DEK): without it any 32 bytes would
 * "succeed" and shadow later methods. KEKs from failed attempts are zeroed.
 * Any throw, wrong size, or failed verify just moves on to the next method; the
 * final error carries only which method types were attempted, never why they failed.
 * @returns {Promise<{type: string, index: number, kek: Uint8Array}>}
 */
export async function unlock({ methods, verify } = {}) {
  if (typeof verify !== 'function') throw new PasskeyError('INVALID_INPUT', 'verify(kek, method) is required');
  if (!Array.isArray(methods) || methods.length === 0) throw new PasskeyError('INVALID_INPUT', 'methods required');
  const attempted = [];
  for (let i = 0; i < methods.length; i++) {
    const m = methods[i];
    attempted.push(String(m?.type));
    let kek;
    try {
      kek = await m.run();
      if (!(kek instanceof Uint8Array) || kek.length !== 32) { if (kek instanceof Uint8Array) kek.fill(0); continue; }
      if ((await verify(kek, m)) === true) return { type: m.type, index: i, kek };
      kek.fill(0);
    } catch {
      // deliberately swallowed: do not leak which part failed
      if (kek instanceof Uint8Array) kek.fill(0);
    }
  }
  throw new UnlockError(attempted);
}

/**
 * Convenience: a passkey method that performs get() with PRF and derives the KEK.
 * @param {{credentials: {get: Function}, rpId: string, enrollments: Enrollment[], challenge: Uint8Array, purpose: string}} a
 */
export function passkeyMethod({ credentials, rpId, enrollments, challenge, purpose }) {
  return {
    type: 'passkey',
    async run() {
      const act = enrollments.filter(isActive);
      if (act.length === 0) throw new PasskeyError('NO_CREDENTIALS', 'none');
      // one salt per assertion; all enrollments are expected to share the vault's prfSalt
      const salt = fromB64u(act[0].prfSalt);
      const res = await credentials.get(buildGetOptions({
        rpId, challenge, prfSalt: salt,
        credentialIds: act.map((e) => ({ id: fromB64u(e.credentialId), transports: e.transports })),
      }));
      const prf = prfFromAssertion(res);
      if (!prf) throw new PasskeyError('NO_PRF', 'none');
      const used = toB64u(toBytes(res.rawId, 'rawId', MAX_CRED_ID_BYTES));
      if (!act.some((e) => sameId(e, used))) throw new PasskeyError('UNKNOWN_CREDENTIAL', 'none');
      return deriveKekFromPrf(prf, { credentialId: fromB64u(used), purpose });
    },
  };
}
