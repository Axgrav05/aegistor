// SPDX-License-Identifier: Apache-2.0

const B64URL = /^[A-Za-z0-9_-]+$/;
export const FILE_ID_RE = /^[A-Za-z0-9_-]{16,64}$/;
export const DEVICE_ID_RE = /^[A-Za-z0-9_-]{8,64}$/;

/**
 * Check shape only: {v, alg, iv, ct}. Never inspects or decrypts content.
 * @param {unknown} x
 * @returns {boolean}
 */
export function isEnvelope(x) {
  if (!x || typeof x !== 'object' || Array.isArray(x)) return false;
  const keys = Object.keys(x);
  if (!['v', 'alg', 'iv', 'ct'].every((k) => keys.includes(k))) return false;
  const e = /** @type {any} */ (x);
  // optional crypto-core padding flag, bound into the AAD; nothing else allowed
  if (keys.length === 5 ? !(keys.includes('pad') && (e.pad === 0 || e.pad === 1)) : keys.length !== 4) return false;
  return (
    Number.isInteger(e.v) && e.v >= 1 && e.v <= 1000 &&
    typeof e.alg === 'string' && /^[A-Za-z0-9_-]{1,32}$/.test(e.alg) &&
    typeof e.iv === 'string' && e.iv.length >= 8 && e.iv.length <= 64 && B64URL.test(e.iv) &&
    typeof e.ct === 'string' && e.ct.length >= 1 && B64URL.test(e.ct)
  );
}

/** Device record: {label, wrapped}. wrapped is an opaque base64url blob. */
export function isDeviceRecord(x, maxWrapped = 8192) {
  if (!x || typeof x !== 'object' || Array.isArray(x)) return false;
  const keys = Object.keys(x);
  if (keys.length !== 2 || !keys.includes('label') || !keys.includes('wrapped')) return false;
  const d = /** @type {any} */ (x);
  return (
    typeof d.label === 'string' && d.label.length >= 1 && d.label.length <= 64 &&
    // eslint-disable-next-line no-control-regex
    !/[\u0000-\u001f\u007f]/.test(d.label) &&
    typeof d.wrapped === 'string' && d.wrapped.length >= 1 && d.wrapped.length <= maxWrapped && B64URL.test(d.wrapped)
  );
}
