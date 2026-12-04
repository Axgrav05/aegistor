// SPDX-License-Identifier: Apache-2.0

/**
 * Storage interface (values are opaque ciphertext or JSON text; never interpreted).
 *
 * @typedef {string|Uint8Array} Value
 * @typedef {{value: Value, rev: number, size: number}} Entry
 * @typedef {{ok: true, rev: number} | {ok: false, rev: number|null}} PutResult
 * @typedef {Object} Storage
 * @property {(key: string) => Promise<Entry|null>} get
 * @property {(key: string, value: Value, opts?: {expectedRev?: number|null}) => Promise<PutResult>} put
 *   expectedRev: undefined = unconditional, null = must not exist, number = must equal current rev.
 * @property {(key: string, opts?: {expectedRev?: number}) => Promise<boolean>} delete
 *   with expectedRev, deletes only if the current rev matches (false otherwise)
 * @property {(id: string, value: string) => Promise<{ok: true, rev: number}|{ok: false, revoked: true}>} [putDevice]
 *   writes dev/<id> unless revoked/<id> exists, checked INSIDE the adapter operation
 * @property {(id: string, ts: number) => Promise<boolean>} [revokeDevice]
 *   writes the revoked marker FIRST, then deletes dev/<id>; resolves true if the device existed
 * @property {boolean} [concurrencySafe] true only when put(expectedRev) is a real atomic compare-and-swap
 * @property {(prefix: string) => Promise<Array<{key: string, rev: number, size: number}>>} list  sorted by key
 */

const enc = new TextEncoder();
/** @param {Value} v */
export const byteSize = (v) => (typeof v === 'string' ? enc.encode(v).byteLength : v.byteLength);

/**
 * Generic (NON-atomic) device operations built on get/put/delete, for adapters without
 * transactions (Workers KV). Marker is written before the delete; putDevice re-checks the
 * marker after writing and undoes the write if a revoke interleaved.
 * @param {Storage} st
 */
export function deviceOps(st) {
  return {
    /** @param {string} id @param {string} value */
    async putDevice(id, value) {
      if (await st.get(`revoked/${id}`)) return { ok: false, revoked: true };
      const r = await st.put(`dev/${id}`, value);
      if (!r.ok) throw new Error('device write failed');
      if (await st.get(`revoked/${id}`)) { await st.delete(`dev/${id}`); return { ok: false, revoked: true }; }
      return { ok: true, rev: r.rev };
    },
    /** @param {string} id @param {number} ts */
    async revokeDevice(id, ts) {
      const m = await st.put(`revoked/${id}`, String(ts));
      if (!m.ok) throw new Error('revocation marker write failed');
      return st.delete(`dev/${id}`);
    },
  };
}

/** In-memory adapter. Single-threaded, so CAS is atomic. For tests and local dev. @returns {Storage} */
export function createMemoryStorage() {
  /** @type {Map<string, Entry>} */
  const m = new Map();
  return {
    async get(key) {
      const e = m.get(key);
      return e ? { ...e } : null;
    },
    async put(key, value, { expectedRev } = {}) {
      const cur = m.get(key);
      if (expectedRev === null && cur) return { ok: false, rev: cur.rev };
      if (typeof expectedRev === 'number' && (!cur || cur.rev !== expectedRev)) return { ok: false, rev: cur ? cur.rev : null };
      const rev = (cur ? cur.rev : 0) + 1;
      m.set(key, { value, rev, size: byteSize(value) });
      return { ok: true, rev };
    },
    async delete(key, { expectedRev } = {}) {
      if (typeof expectedRev === 'number' && m.get(key)?.rev !== expectedRev) return false;
      return m.delete(key);
    },
    async putDevice(id, value) {
      if (m.has(`revoked/${id}`)) return { ok: false, revoked: true };
      const cur = m.get(`dev/${id}`);
      const rev = (cur ? cur.rev : 0) + 1;
      m.set(`dev/${id}`, { value, rev, size: byteSize(value) });
      return { ok: true, rev };
    },
    async revokeDevice(id, ts) {
      m.set(`revoked/${id}`, { value: String(ts), rev: 1, size: 13 });
      return m.delete(`dev/${id}`);
    },
    concurrencySafe: true,
    async list(prefix) {
      return [...m.entries()]
        .filter(([k]) => k.startsWith(prefix))
        .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
        .map(([key, e]) => ({ key, rev: e.rev, size: e.size }));
    },
  };
}
