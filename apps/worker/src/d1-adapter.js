// SPDX-License-Identifier: Apache-2.0
import { byteSize } from './storage.js';
import { REPLAY_SCHEMA } from './replay-store.js';

/**
 * Cloudflare D1 adapter, written against the documented D1 prepared-statement API:
 * `db.prepare(sql).bind(...).run() / .first() / .all()` and `db.batch([...])`, where `run()`
 * resolves `{success, meta: {changes}}`. TESTED ONLY WITH A FAKE (test/helpers-d1.js, SQLite backed).
 *
 * Revision compare-and-swap is ONE atomic statement: `UPDATE ... WHERE key = ? AND rev = ?`
 * and `meta.changes` tells whether it won. Strongly consistent (single primary), so this is
 * the adapter to use in production, including for revocation state.
 *
 * Schema: apply D1_SCHEMA once (wrangler d1 execute).
 * @param {any} db D1Database binding
 * @returns {import('./storage.js').Storage}
 */
export const D1_SCHEMA = `CREATE TABLE IF NOT EXISTS kv (
  key TEXT PRIMARY KEY NOT NULL,
  value BLOB NOT NULL,
  t TEXT NOT NULL,
  rev INTEGER NOT NULL,
  size INTEGER NOT NULL
);
${REPLAY_SCHEMA}`;

const UPSERT_SET = 'value = excluded.value, t = excluded.t, rev = kv.rev + 1, size = excluded.size';

export function createD1Storage(db) {
  const stmt = (sql, ...args) => db.prepare(sql).bind(...args);
  const toBind = (value) => (typeof value === 'string' ? value : value.buffer.slice(value.byteOffset, value.byteOffset + value.byteLength));
  const kind = (value) => (typeof value === 'string' ? 's' : 'b');
  const fromDb = (v, t) => {
    if (t === 's') return typeof v === 'string' ? v : new TextDecoder().decode(Uint8Array.from(v));
    return v instanceof ArrayBuffer ? new Uint8Array(v) : Uint8Array.from(v); // D1 returns BLOBs as number arrays
  };
  const changes = (r) => {
    if (!r || r.success === false) throw new Error('d1 write failed');
    return r.meta?.changes ?? 0;
  };
  const curRev = async (key) => (await stmt('SELECT rev FROM kv WHERE key = ?', key).first())?.rev ?? null;

  return {
    concurrencySafe: true,
    async get(key) {
      const r = await stmt('SELECT value, t, rev, size FROM kv WHERE key = ?', key).first();
      if (!r) return null;
      return { value: fromDb(r.value, r.t), rev: r.rev, size: r.size };
    },
    async put(key, value, { expectedRev } = {}) {
      const size = byteSize(value);
      if (expectedRev === null) {
        const n = changes(await stmt(
          'INSERT INTO kv (key, value, t, rev, size) VALUES (?, ?, ?, 1, ?) ON CONFLICT(key) DO NOTHING',
          key, toBind(value), kind(value), size).run());
        return n === 1 ? { ok: true, rev: 1 } : { ok: false, rev: await curRev(key) };
      }
      if (typeof expectedRev === 'number') {
        const n = changes(await stmt(
          'UPDATE kv SET value = ?, t = ?, rev = rev + 1, size = ? WHERE key = ? AND rev = ?',
          toBind(value), kind(value), size, key, expectedRev).run());
        return n === 1 ? { ok: true, rev: expectedRev + 1 } : { ok: false, rev: await curRev(key) };
      }
      const r = await stmt(
        `INSERT INTO kv (key, value, t, rev, size) VALUES (?, ?, ?, 1, ?) ON CONFLICT(key) DO UPDATE SET ${UPSERT_SET} RETURNING rev`,
        key, toBind(value), kind(value), size).first();
      if (!r) throw new Error('d1 write failed');
      return { ok: true, rev: r.rev };
    },
    async delete(key, { expectedRev } = {}) {
      const n = typeof expectedRev === 'number'
        ? changes(await stmt('DELETE FROM kv WHERE key = ? AND rev = ?', key, expectedRev).run())
        : changes(await stmt('DELETE FROM kv WHERE key = ?', key).run());
      return n > 0;
    },
    async list(prefix) {
      const r = await stmt('SELECT key, rev, size FROM kv WHERE key >= ? AND key < ? ORDER BY key', prefix, `${prefix}￿`).all();
      return (r.results || []).map((x) => ({ key: x.key, rev: x.rev, size: x.size }));
    },
    /** Atomic: the revoked marker is checked inside the same statement that writes the device. */
    async putDevice(id, value) {
      const n = changes(await stmt(
        `INSERT INTO kv (key, value, t, rev, size) SELECT ?, ?, 's', 1, ? WHERE NOT EXISTS (SELECT 1 FROM kv WHERE key = ?) ON CONFLICT(key) DO UPDATE SET ${UPSERT_SET}`,
        `dev/${id}`, value, byteSize(value), `revoked/${id}`).run());
      if (n === 0) return { ok: false, revoked: true };
      return { ok: true, rev: await curRev(`dev/${id}`) };
    },
    /** One transaction (D1 batch), marker statement first. */
    async revokeDevice(id, ts) {
      const res = await db.batch([
        stmt(`INSERT INTO kv (key, value, t, rev, size) VALUES (?, ?, 's', 1, ?) ON CONFLICT(key) DO UPDATE SET ${UPSERT_SET}`,
          `revoked/${id}`, String(ts), String(ts).length),
        stmt('DELETE FROM kv WHERE key = ?', `dev/${id}`),
      ]);
      if (!res || res.length !== 2 || res.some((x) => x.success === false)) throw new Error('d1 revoke failed');
      return (res[1].meta?.changes ?? 0) > 0;
    },
  };
}
