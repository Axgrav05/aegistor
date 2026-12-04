// SPDX-License-Identifier: Apache-2.0
// One-time pairing codes: an admin mints a code, a new device redeems it once for a short-lived bearer token.
// Pairing grants API access only. It carries NO key material: the new device still needs the recovery key,
// passphrase or passkey to decrypt anything.
//
// Storage: `pair/<sha256 hex of code>` -> JSON {h, exp, scope, role, device}. The code itself is never stored or logged.
// Redeem is claimed atomically twice over: replay-store `claim` (D1-backed when bound, else per-isolate memory) AND a
// revision-conditional delete of the record (atomic on D1 and memory). Exactly one concurrent redeemer wins.
import { HttpError, json, readBodyLimited } from './http.js';
import { mintToken, PAIRED_TOKEN_LIFETIME_S, MAX_TOKEN_LIFETIME_S } from './auth.js';

export const PAIR_DEFAULT_TTL_S = 10 * 60;
export const PAIR_MIN_TTL_S = 30;
export const PAIR_MAX_TTL_S = 60 * 60;
export const PAIR_MAX_PENDING = 100;
export const PAIR_PREFIX = 'pair/';
const CODE_RE = /^[A-Za-z0-9_-]{43}$/; // 32 random bytes, base64url, unpadded (256 bits)
const TE = new TextEncoder();
const DEC = new TextDecoder();

const b64u = (bytes) => btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
export const hashCode = async (code) => hex(await crypto.subtle.digest('SHA-256', TE.encode(code)));

/** Constant-time string equality (equal-length hex digests). */
function ctEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}

const invalid = () => new HttpError(401, 'invalid_code', 'Pairing link is invalid, expired or already used');

async function jsonBody(request, max = 1024) {
  const body = await readBodyLimited(request, max);
  if (body.byteLength === 0) return {};
  const v = JSON.parse(DEC.decode(body));
  if (!v || typeof v !== 'object' || Array.isArray(v)) throw new Error('shape');
  return v;
}

/** POST /v1/pair (admin). Body (all optional): {scope: 'ro'|'rw', ttlSeconds, role: 'user'|'agent'}. */
export async function createPairing(c) {
  let b;
  try { b = await jsonBody(c.request); } catch (e) {
    if (e instanceof HttpError) throw e;
    throw new HttpError(422, 'invalid_pairing', 'Invalid pairing request');
  }
  const bad = () => new HttpError(422, 'invalid_pairing', 'Invalid pairing request');
  for (const k of Object.keys(b)) if (!['scope', 'ttlSeconds', 'role'].includes(k)) throw bad();
  const scope = b.scope ?? 'rw';
  const role = b.role ?? 'user';
  const ttl = b.ttlSeconds ?? PAIR_DEFAULT_TTL_S;
  if (scope !== 'ro' && scope !== 'rw') throw bad(); // admin can never be minted through pairing
  if (role !== 'user' && role !== 'agent') throw bad();
  // A role "user" token is what unlocks step-up. Only a human session (unsigned request, bearer role "user") may mint one;
  // an agent holding an admin token can still create role "agent" pairings but can never launder itself into role "user".
  if (role === 'user' && !c.human) throw Object.assign(new HttpError(403, 'human_required', 'A signed-in human session is required'), { auditReason: 'human_required' });
  if (!Number.isInteger(ttl) || ttl < PAIR_MIN_TTL_S || ttl > PAIR_MAX_TTL_S) throw bad();

  const nowS = Math.floor(c.now() / 1000);
  // Bound outstanding codes; prune expired ones first (best effort).
  let pending = await c.storage.list(PAIR_PREFIX);
  if (pending.length >= PAIR_MAX_PENDING) {
    for (const p of pending) {
      const e = await c.storage.get(p.key);
      let exp = 0;
      try { exp = JSON.parse(e.value).exp; } catch { /* corrupt: drop */ }
      if (!e || !(exp > nowS)) await c.storage.delete(p.key);
    }
    pending = await c.storage.list(PAIR_PREFIX);
    if (pending.length >= PAIR_MAX_PENDING) throw new HttpError(429, 'too_many_pending', 'Too many pending pairing codes');
  }

  const code = b64u(crypto.getRandomValues(new Uint8Array(32)));
  const h = await hashCode(code);
  const device = `dev_${b64u(crypto.getRandomValues(new Uint8Array(12)))}`;
  const exp = nowS + ttl;
  const r = await c.storage.put(`${PAIR_PREFIX}${h}`, JSON.stringify({ h, exp, scope, role, device }), { expectedRev: null });
  if (!r.ok) throw new Error('pairing write failed'); // 256-bit collision: impossible; generic 500
  return json({ code, expires: exp, ttlSeconds: ttl, scope, role }, 201);
}

/** POST /v1/pair/redeem (unauthenticated). Body {code}. Every failure is the same 401. */
export async function redeemPairing(c, replay) {
  let code;
  try { code = (await jsonBody(c.request)).code; } catch (e) {
    if (e instanceof HttpError) throw e; // 413 only
    throw invalid();
  }
  if (typeof code !== 'string' || !CODE_RE.test(code)) throw invalid();
  const h = await hashCode(code);
  const key = `${PAIR_PREFIX}${h}`;
  const entry = await c.storage.get(key);
  if (!entry) throw invalid();
  let rec;
  try { rec = JSON.parse(entry.value); } catch { throw invalid(); }
  if (!rec || !ctEqual(rec.h, h)) throw invalid();
  const nowS = Math.floor(c.now() / 1000);
  if (!(Number.isInteger(rec.exp) && rec.exp > nowS)) {
    try { await c.storage.delete(key, { expectedRev: entry.rev }); } catch { /* best effort */ }
    throw invalid();
  }
  const cap = Number(c.env.MAX_TOKEN_LIFETIME_SECONDS) > 0 ? Number(c.env.MAX_TOKEN_LIFETIME_SECONDS) : MAX_TOKEN_LIFETIME_S;
  const life = Math.min(PAIRED_TOKEN_LIFETIME_S, cap, MAX_TOKEN_LIFETIME_S);
  const exp = nowS + life;
  const token = await mintToken(c.env, { sub: rec.device, scope: rec.scope, role: rec.role, exp });
  // Minted BEFORE the claim so a misconfiguration (500) cannot burn the code; only the claim winner ever sees the token.
  // Atomic claim #1: replay store (live for the code's remaining life plus a margin so it cannot be re-claimed).
  if (!(await replay.checkAndStore(`pair:${h}`, rec.exp + 60, nowS))) throw invalid();
  // Atomic claim #2: revision-conditional delete; only one racer can remove the record.
  if (!(await c.storage.delete(key, { expectedRev: entry.rev }))) throw invalid();

  return json({ token, device: rec.device, scope: rec.scope, role: rec.role, expires: exp }, 200);
}
