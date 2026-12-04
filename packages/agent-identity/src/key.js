// SPDX-License-Identifier: Apache-2.0
// Strict Ed25519 public key validation. WebCrypto's importKey accepts ANY 32 bytes (identity point, small-order
// points, non-points), and a small-order public key makes signatures verify for messages the key holder never signed.
// This module accepts only canonical encodings of points in the prime-order subgroup, excluding the identity.
// Pure BigInt arithmetic in extended coordinates; no I/O. A check takes a few milliseconds.

const P = (1n << 255n) - 19n;
const L = (1n << 252n) + 27742317777372353535851937790883648493n; // subgroup order
const mod = (a) => { const r = a % P; return r >= 0n ? r : r + P; };
const pow = (b, e) => { let r = 1n; b = mod(b); while (e > 0n) { if (e & 1n) r = (r * b) % P; b = (b * b) % P; e >>= 1n; } return r; };
const inv = (a) => pow(a, P - 2n);
const D = mod(-121665n * inv(121666n));
const D2 = mod(2n * D);
const SQRT_M1 = pow(2n, (P - 1n) / 4n);

/** @returns {Uint8Array|null} 32 raw bytes from base64url (43 chars, canonical) or a Uint8Array */
function toBytes(v) {
  if (v instanceof Uint8Array) return v.length === 32 ? v : null;
  if (typeof v !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(v)) return null;
  const s = v.replaceAll('-', '+').replaceAll('_', '/') + '=';
  const raw = Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  if (raw.length !== 32) return null;
  return btoa(String.fromCharCode(...raw)).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '') === v ? raw : null;
}

/** Decodes a point per RFC 8032 5.1.3. Returns extended coordinates or null (non-canonical / not on the curve). */
function decode(bytes) {
  let y = 0n;
  for (let i = 31; i >= 0; i--) y = (y << 8n) | BigInt(bytes[i]);
  const sign = Number(y >> 255n);
  y &= (1n << 255n) - 1n;
  if (y >= P) return null; // non-canonical y
  const y2 = mod(y * y);
  const u = mod(y2 - 1n);
  const v = mod(D * y2 + 1n);
  const x2 = mod(u * inv(v));
  let x = pow(x2, (P + 3n) / 8n);
  if (mod(x * x - x2) !== 0n) x = mod(x * SQRT_M1);
  if (mod(x * x - x2) !== 0n) return null; // not a point
  if (x === 0n && sign === 1) return null;
  if (Number(x & 1n) !== sign) x = mod(P - x);
  return { X: x, Y: y, Z: 1n, T: mod(x * y) };
}

function add(p, q) {
  const A = mod((p.Y - p.X) * (q.Y - q.X));
  const B = mod((p.Y + p.X) * (q.Y + q.X));
  const C = mod(p.T * D2 * q.T);
  const Dd = mod(2n * p.Z * q.Z);
  const E = B - A; const F = Dd - C; const G = Dd + C; const H = B + A;
  return { X: mod(E * F), Y: mod(G * H), T: mod(E * H), Z: mod(F * G) };
}

function dbl(p) {
  const A = mod(p.X * p.X);
  const B = mod(p.Y * p.Y);
  const C = mod(2n * p.Z * p.Z);
  const Dd = mod(-A);
  const E = mod((p.X + p.Y) * (p.X + p.Y) - A - B);
  const G = Dd + B; const F = G - C; const H = Dd - B;
  return { X: mod(E * F), Y: mod(G * H), T: mod(E * H), Z: mod(F * G) };
}

const IDENTITY = { X: 0n, Y: 1n, Z: 1n, T: 0n };
const isIdentity = (p) => mod(p.X) === 0n && mod(p.Y - p.Z) === 0n;

function mul(p, k) {
  let r = IDENTITY;
  for (let i = k.toString(2).length - 1; i >= 0; i--) {
    r = dbl(r);
    if ((k >> BigInt(i)) & 1n) r = add(r, p);
  }
  return r;
}

/**
 * @param {string|Uint8Array} key base64url (43 chars, canonical) or 32 raw bytes
 * @returns {{ok: true} | {ok: false, reason: 'format'|'non-canonical-or-not-on-curve'|'small-order'|'not-prime-order'}}
 */
export function validateEd25519PublicKey(key) {
  const bytes = toBytes(key);
  if (!bytes) return { ok: false, reason: 'format' };
  const pt = decode(bytes);
  if (!pt) return { ok: false, reason: 'non-canonical-or-not-on-curve' };
  if (isIdentity(dbl(dbl(dbl(pt))))) return { ok: false, reason: 'small-order' };
  if (!isIdentity(mul(pt, L))) return { ok: false, reason: 'not-prime-order' };
  return { ok: true };
}

/** Test helpers only (not part of the public API). */
export const _internals = {
  decode, add, mul, L,
  encode(p) {
    const zi = inv(p.Z);
    const x = mod(p.X * zi); const y = mod(p.Y * zi);
    let v = y | (BigInt(Number(x & 1n)) << 255n);
    const out = new Uint8Array(32);
    for (let i = 0; i < 32; i++) { out[i] = Number(v & 0xffn); v >>= 8n; }
    return out;
  },
};
