// SPDX-License-Identifier: Apache-2.0
// Human-only step-up (locked decision 1). A fresh WebAuthn assertion (userVerification) made with an ENROLLED public key
// is exchanged for a 5 minute `stepup` token bound to one action class, the bearer's device and (at most) the bearer's scope.
//
// Storage (all through the Storage interface; values are JSON text):
//   stepup/cred/<sha256 hex of credentialId> -> {id, pub (SPKI b64url, ES256 P-256), alg: -7, signCount, created}
//   stepup/chal/<sha256 hex of challenge>    -> {h, sub, act, exp, bind?}   HASH ONLY: the raw challenge is never stored or logged
// A challenge is claimed exactly once, twice over (like pairing): replay-store claim AND a revision-conditional delete.
// Every verify failure is the same generic 401; the audit trail gets a non-secret reason code through err.auditReason.
//
// Only ES256 is supported (COSE alg -7, SPKI P-256). RS256/EdDSA credentials are rejected at enrollment.
import { HttpError, json, readBodyLimited } from './http.js';
import { mintToken, verifyStepupToken, b64u, unb64u, STEPUP_TOKEN_LIFETIME_S } from './auth.js';
import { STEPUP_ACTIONS, isStepupAction } from '../../../packages/anomaly-engine/src/operations.js';

export const STEPUP_CHALLENGE_TTL_S = 120;
export const STEPUP_MAX_CREDENTIALS = 10;
export const STEPUP_MAX_PENDING = 100;
export const CRED_PREFIX = 'stepup/cred/';
export const CHAL_PREFIX = 'stepup/chal/';
const SPKI_P256_BYTES = 91;
const MIN_CRED_ID_BYTES = 16;
const MAX_CRED_ID_BYTES = 1023; // WebAuthn maximum
const MAX_CLIENT_DATA_BYTES = 2048;
const MAX_AUTH_DATA_BYTES = 1024;
const MAX_SIG_BYTES = 80; // ES256 DER is at most 72
const CHALLENGE_RE = /^[A-Za-z0-9_-]{43}$/; // 32 bytes, base64url, unpadded
const BIND_RE = /^[0-9a-f]{64}$/; // SHA-256 hex of the exact request being confirmed (the MCP bridge's requestDigest)
const TE = new TextEncoder();
const DEC = new TextDecoder('utf-8', { fatal: true });

const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
const sha256 = async (bytes) => new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
const sha256Hex = async (x) => hex(await sha256(typeof x === 'string' ? TE.encode(x) : x));

function ctEqual(a, b) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= (a[i] ?? 0) ^ (b[i] ?? 0);
  return d === 0;
}
const ctEqualStr = (a, b) => typeof a === 'string' && typeof b === 'string' && ctEqual(TE.encode(a), TE.encode(b));

/** The one generic failure. `reason` goes to the audit trail only (never into the response). */
const fail = (reason) => Object.assign(new HttpError(401, 'stepup_failed', 'Step-up failed'), { auditReason: reason });
const bad = (reason) => Object.assign(new HttpError(422, 'invalid_stepup', 'Invalid step-up request'), { auditReason: reason });

async function parseBody(request, make, max = 16 * 1024) {
  const body = await readBodyLimited(request, max);
  try {
    const v = JSON.parse(DEC.decode(body));
    if (!v || typeof v !== 'object' || Array.isArray(v)) throw new Error('shape');
    return v;
  } catch (e) {
    if (e instanceof HttpError) throw e;
    throw make('body');
  }
}
const onlyKeys = (o, keys) => { const k = Object.keys(o); return k.length === keys.length && keys.every((x) => k.includes(x)); };
function b64uBytes(s, min, max, make, why) {
  if (typeof s !== 'string' || s.length > Math.ceil((max * 4) / 3) + 2) throw make(why);
  let out;
  try { out = unb64u(s); } catch { throw make(why); }
  if (out.length < min || out.length > max) throw make(why);
  return out;
}

const credKey = async (idBytes) => `${CRED_PREFIX}${await sha256Hex(idBytes)}`;

/** Strict ES256 SPKI import; the key must round-trip to the identical 91 bytes (no trailing data, no alternate encodings). */
async function importEs256(spki, usages = ['verify']) {
  if (spki.length !== SPKI_P256_BYTES) throw new Error('spki length');
  const key = await crypto.subtle.importKey('spki', spki, { name: 'ECDSA', namedCurve: 'P-256' }, true, usages);
  const again = new Uint8Array(await crypto.subtle.exportKey('spki', key));
  if (!ctEqual(again, spki)) throw new Error('spki not canonical');
  return key;
}

/* ---------------- credentials ---------------- */

async function listCreds(storage) { return storage.list(CRED_PREFIX); }

/** True when no step-up credential is enrolled yet (first enrollment is trust-on-first-use). */
export async function noCredentials(storage) { return (await listCreds(storage)).length === 0; }

/** POST /v1/stepup/credential. Body {credentialId, publicKey} (base64url; publicKey = SPKI DER, ES256 P-256). */
export async function enrollCredential(c) {
  const b = await parseBody(c.request, bad);
  if (!onlyKeys(b, ['credentialId', 'publicKey'])) throw bad('shape');
  const id = b64uBytes(b.credentialId, MIN_CRED_ID_BYTES, MAX_CRED_ID_BYTES, bad, 'credential_id');
  const spki = b64uBytes(b.publicKey, SPKI_P256_BYTES, SPKI_P256_BYTES, bad, 'public_key');
  try { await importEs256(spki); } catch { throw bad('public_key'); }
  if ((await listCreds(c.storage)).length >= STEPUP_MAX_CREDENTIALS) throw new HttpError(409, 'too_many_credentials', 'Too many step-up credentials');
  const rec = { id: b.credentialId, pub: b.publicKey, alg: -7, signCount: 0, created: Math.floor(c.now() / 1000) };
  const r = await c.storage.put(await credKey(id), JSON.stringify(rec), { expectedRev: null });
  if (!r.ok) throw new HttpError(409, 'conflict', 'Credential already enrolled');
  return json({ id: rec.id, created: rec.created }, 201);
}

/** GET /v1/stepup/credential: ids only (public keys are not secret but are not needed by clients). */
export async function listCredentials(c) {
  const out = [];
  for (const { key } of await listCreds(c.storage)) {
    const e = await c.storage.get(key);
    if (!e) continue;
    try { const r = JSON.parse(e.value); out.push({ id: r.id, created: r.created }); } catch { /* skip corrupt */ }
  }
  return json({ credentials: out });
}

/** DELETE /v1/stepup/credential/:id */
export async function deleteCredential(c) {
  const id = b64uBytes(c.id, MIN_CRED_ID_BYTES, MAX_CRED_ID_BYTES, (r) => new HttpError(400, 'invalid_id', 'Invalid id', undefined), 'id');
  const ok = await c.storage.delete(await credKey(id));
  if (!ok) throw new HttpError(404, 'not_found', 'Not found');
  return new Response(null, { status: 204 });
}

/* ---------------- challenge ---------------- */

/**
 * POST /v1/stepup/challenge. Body {action} or {action, bind}. Returns a single-use challenge bound to the bearer's device and
 * that action. With `bind` (64 hex) the resulting token is tied to that ONE request digest and is consumed via
 * POST /v1/stepup/consume instead of being usable on ordinary routes.
 */
export async function issueChallenge(c) {
  const b = await parseBody(c.request, bad, 1024);
  if (!(onlyKeys(b, ['action']) || onlyKeys(b, ['action', 'bind'])) || !isStepupAction(b.action)) throw bad('action');
  if (b.bind !== undefined && (typeof b.bind !== 'string' || !BIND_RE.test(b.bind))) throw bad('bind');
  const creds = await listCreds(c.storage);
  if (creds.length === 0) throw new HttpError(409, 'stepup_not_enrolled', 'No step-up credential is enrolled');
  const nowS = Math.floor(c.now() / 1000);
  let pending = await c.storage.list(CHAL_PREFIX);
  if (pending.length >= STEPUP_MAX_PENDING) {
    for (const p of pending) {
      const e = await c.storage.get(p.key);
      let exp = 0;
      try { exp = JSON.parse(e.value).exp; } catch { /* corrupt: drop */ }
      if (!e || !(exp > nowS)) await c.storage.delete(p.key);
    }
    pending = await c.storage.list(CHAL_PREFIX);
    if (pending.length >= STEPUP_MAX_PENDING) throw new HttpError(429, 'too_many_pending', 'Too many pending step-up challenges');
  }
  const challenge = b64u(crypto.getRandomValues(new Uint8Array(32)));
  const h = await sha256Hex(challenge);
  const exp = nowS + STEPUP_CHALLENGE_TTL_S;
  const r = await c.storage.put(`${CHAL_PREFIX}${h}`, JSON.stringify({ h, sub: c.principal.device, act: b.action, exp, ...(b.bind !== undefined ? { bind: b.bind } : {}) }), { expectedRev: null });
  if (!r.ok) throw new Error('challenge write failed');
  const allowCredentials = [];
  for (const { key } of creds) {
    const e = await c.storage.get(key);
    try { if (e) allowCredentials.push(JSON.parse(e.value).id); } catch { /* skip corrupt */ }
  }
  return json({ challenge, action: b.action, ...(b.bind !== undefined ? { bind: b.bind } : {}), expires: exp, ttlSeconds: STEPUP_CHALLENGE_TTL_S, rpId: c.rpId, allowCredentials }, 201);
}

/* ---------------- assertion verification ---------------- */

/** Strict DER ECDSA-Sig-Value -> 64 byte r||s (what WebCrypto verifies). Returns null on any deviation. */
export function derToRawEs256(der) {
  let o = 0;
  const readLen = () => {
    const first = der[o++];
    if (first === undefined) return -1;
    if (first < 0x80) return first;
    if (first !== 0x81) return -1; // lengths here never exceed 255
    const l = der[o++];
    return l === undefined || l < 0x80 ? -1 : l; // minimal encoding
  };
  if (der[o++] !== 0x30) return null;
  const total = readLen();
  if (total < 0 || o + total !== der.length) return null;
  const out = new Uint8Array(64);
  for (let part = 0; part < 2; part++) {
    if (der[o++] !== 0x02) return null;
    const len = readLen();
    if (len < 1 || len > 33 || o + len > der.length) return null;
    let v = der.subarray(o, o + len);
    o += len;
    if (v[0] & 0x80) return null; // negative
    if (v.length > 1 && v[0] === 0 && !(v[1] & 0x80)) return null; // non-minimal
    if (v[0] === 0 && v.length > 1) v = v.subarray(1);
    if (v.length > 32) return null;
    out.set(v, part * 32 + (32 - v.length));
  }
  return o === der.length ? out : null;
}

/** Expected RP ID and origin: this deployment's own (PUBLIC_URL / request origin), unless explicitly configured. */
export function expectedRp(env, selfOrigin) {
  let origin = selfOrigin;
  if (env.STEPUP_ORIGIN) { try { origin = new URL(String(env.STEPUP_ORIGIN)).origin; } catch { throw new Error('STEPUP_ORIGIN invalid'); } }
  const host = new URL(origin).hostname;
  const rpId = env.STEPUP_RP_ID ? String(env.STEPUP_RP_ID).toLowerCase() : host;
  if (!(host === rpId || host.endsWith(`.${rpId}`))) throw new Error('STEPUP_RP_ID must be the origin host or a registrable suffix of it');
  return { origin, rpId };
}

/** POST /v1/stepup/verify. Body {credentialId, clientDataJSON, authenticatorData, signature} (base64url). Mints the step-up token. */
export async function verifyAssertion(c, replay) {
  const b = await parseBody(c.request, fail);
  if (!onlyKeys(b, ['credentialId', 'clientDataJSON', 'authenticatorData', 'signature'])) throw fail('shape');
  const credId = b64uBytes(b.credentialId, MIN_CRED_ID_BYTES, MAX_CRED_ID_BYTES, fail, 'credential_id');
  const clientBytes = b64uBytes(b.clientDataJSON, 2, MAX_CLIENT_DATA_BYTES, fail, 'client_data');
  const authData = b64uBytes(b.authenticatorData, 37, MAX_AUTH_DATA_BYTES, fail, 'auth_data');
  const sigDer = b64uBytes(b.signature, 8, MAX_SIG_BYTES, fail, 'signature_shape');

  let cd;
  try { cd = JSON.parse(DEC.decode(clientBytes)); } catch { throw fail('client_data'); }
  if (!cd || typeof cd !== 'object' || Array.isArray(cd)) throw fail('client_data');
  if (cd.type !== 'webauthn.get') throw fail('type');
  if (typeof cd.challenge !== 'string' || !CHALLENGE_RE.test(cd.challenge)) throw fail('challenge_shape');
  if (cd.crossOrigin === true || cd.topOrigin !== undefined) throw fail('cross_origin');

  // 1. Locate and CLAIM the challenge (single use, bound to this bearer). From here on a failure burns the challenge.
  const h = await sha256Hex(cd.challenge);
  const key = `${CHAL_PREFIX}${h}`;
  const entry = await c.storage.get(key);
  if (!entry) throw fail('challenge_unknown');
  let rec;
  try { rec = JSON.parse(entry.value); } catch { throw fail('challenge_corrupt'); }
  if (!rec || !ctEqualStr(rec.h, h) || !isStepupAction(rec.act)) throw fail('challenge_corrupt');
  if (rec.bind !== undefined && (typeof rec.bind !== 'string' || !BIND_RE.test(rec.bind))) throw fail('challenge_corrupt');
  const nowS = Math.floor(c.now() / 1000);
  if (!(Number.isInteger(rec.exp) && rec.exp > nowS)) {
    try { await c.storage.delete(key, { expectedRev: entry.rev }); } catch { /* best effort */ }
    throw fail('challenge_expired');
  }
  if (rec.sub !== c.principal.device) throw fail('challenge_subject');
  if (!(await replay.checkAndStore(`stepup:${h}`, rec.exp + 60, nowS))) throw fail('challenge_replayed');
  if (!(await c.storage.delete(key, { expectedRev: entry.rev }))) throw fail('challenge_replayed');

  // 2. Origin and RP ID.
  const { origin, rpId } = expectedRp(c.env, c.selfOrigin);
  if (typeof cd.origin !== 'string' || !ctEqualStr(cd.origin, origin)) throw fail('origin');
  if (!ctEqual(authData.subarray(0, 32), await sha256(TE.encode(rpId)))) throw fail('rp_id_hash');

  // 3. Flags: user present AND user verified; no attested credential data in an assertion.
  const flags = authData[32];
  if (!(flags & 0x01)) throw fail('flag_up');
  if (!(flags & 0x04)) throw fail('flag_uv');
  if (flags & 0x40) throw fail('flag_at');
  const signCount = ((authData[33] << 24) | (authData[34] << 16) | (authData[35] << 8) | authData[36]) >>> 0;

  // 4. Signature over authenticatorData || SHA-256(clientDataJSON) with the enrolled key.
  const kEntry = await c.storage.get(await credKey(credId));
  if (!kEntry) throw fail('credential_unknown');
  let cred;
  try { cred = JSON.parse(kEntry.value); } catch { throw fail('credential_corrupt'); }
  if (!cred || cred.alg !== -7 || !Number.isInteger(cred.signCount) || cred.signCount < 0) throw fail('credential_corrupt');
  let pub;
  try { pub = await importEs256(unb64u(cred.pub)); } catch { throw fail('credential_corrupt'); }
  const raw = derToRawEs256(sigDer);
  if (!raw) throw fail('signature_shape');
  const signed = new Uint8Array(authData.length + 32);
  signed.set(authData, 0);
  signed.set(await sha256(clientBytes), authData.length);
  let ok = false;
  try { ok = await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, pub, raw, signed); } catch { ok = false; }
  if (!ok) throw fail('signature');

  // 5. Signature counter: when either side is nonzero it must strictly increase. Stored with a revision CAS.
  if (signCount !== 0 || cred.signCount !== 0) {
    if (signCount <= cred.signCount) throw fail('sign_count');
    const w = await c.storage.put(await credKey(credId), JSON.stringify({ ...cred, signCount }), { expectedRev: kEntry.rev });
    if (!w.ok) throw fail('sign_count');
  }

  // 6. Mint. Scope is inherited from the bearer, never above it. Single action class. 5 minutes.
  const exp = nowS + STEPUP_TOKEN_LIFETIME_S;
  const token = await mintToken(c.env, { sub: c.principal.device, scope: c.principal.scope, role: 'user', stepup: true, act: rec.act, ...(rec.bind !== undefined ? { bind: rec.bind, jti: b64u(crypto.getRandomValues(new Uint8Array(16))) } : {}), exp });
  c.audit({ stepupAction: rec.act });
  return json({ token, action: rec.act, ...(rec.bind !== undefined ? { bind: rec.bind } : {}), scope: c.principal.scope, expires: exp, ttlSeconds: STEPUP_TOKEN_LIFETIME_S }, 200);
}

/**
 * POST /v1/stepup/consume. Body {action, bind}; header X-Stepup-Token. Confirms that a human passkey gesture was made for
 * EXACTLY this request digest and action, and burns the token (single use). This is how a bridge host gets a server-verified
 * answer for one specific request; a token minted for request X cannot be consumed for request Y, and cannot be consumed twice.
 * Every failure is the same generic 401.
 */
export async function consumeStepup(c, replay) {
  const b = await parseBody(c.request, fail, 1024);
  if (!onlyKeys(b, ['action', 'bind']) || !isStepupAction(b.action) || typeof b.bind !== 'string' || !BIND_RE.test(b.bind)) throw fail('shape');
  const tok = c.request.headers.get('x-stepup-token');
  let ok = false;
  try { ok = await verifyStepupToken(tok, c.env, { now: c.now, principal: c.principal, action: b.action, bind: b.bind }); } catch { ok = false; }
  if (!ok) throw fail('token');
  const nowS = Math.floor(c.now() / 1000);
  if (!(await replay.checkAndStore(`stepup-consume:${await sha256Hex(tok)}`, nowS + STEPUP_TOKEN_LIFETIME_S + 60, nowS))) throw fail('token_replayed');
  c.audit({ stepupAction: b.action });
  return json({ consumed: true, action: b.action, bind: b.bind }, 200);
}

export { STEPUP_ACTIONS };
