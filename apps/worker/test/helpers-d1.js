// SPDX-License-Identifier: Apache-2.0
import { DatabaseSync } from 'node:sqlite';
import { D1_SCHEMA } from '../src/d1-adapter.js';

/**
 * Fake D1 binding backed by real in-memory SQLite, so the adapter's conditional UPDATE / INSERT
 * statements are executed with true SQL semantics. Mirrors the D1 API shape:
 * prepare(sql).bind(...).run() -> {success, meta:{changes}}, .first(), .all() -> {results}, batch([...]).
 * BLOB columns come back as number arrays, as in D1.
 * Hooks: `beforeRun(sql)` lets a test inject an async yield to force interleavings.
 */
export function createFakeD1() {
  const sql = new DatabaseSync(':memory:');
  sql.exec(D1_SCHEMA);
  const fix = (a) => a.map((x) => (x instanceof ArrayBuffer ? new Uint8Array(x) : x));
  const row = (r) => {
    if (!r) return r;
    const o = { ...r };
    if (o.value instanceof Uint8Array) o.value = Array.from(o.value);
    return o;
  };
  const d1 = {
    beforeRun: null,
    prepare(q) {
      const mk = (args) => ({
        bind: (...a) => mk(a),
        async run() {
          if (d1.beforeRun) await d1.beforeRun(q);
          const r = sql.prepare(q).run(...fix(args));
          return { success: true, meta: { changes: Number(r.changes) } };
        },
        async first() {
          if (d1.beforeRun) await d1.beforeRun(q);
          return row(sql.prepare(q).get(...fix(args))) ?? null;
        },
        async all() { return { success: true, results: sql.prepare(q).all(...fix(args)).map(row) }; },
        _run: () => { const r = sql.prepare(q).run(...fix(args)); return { success: true, meta: { changes: Number(r.changes) } }; },
      });
      return mk([]);
    },
    async batch(stmts) {
      sql.exec('BEGIN');
      try { const out = stmts.map((s) => s._run()); sql.exec('COMMIT'); return out; } catch (e) { sql.exec('ROLLBACK'); throw e; }
    },
  };
  return d1;
}
