// SPDX-License-Identifier: Apache-2.0

/**
 * Replay store interface: `claim(key, ttlSeconds) => Promise<boolean>`.
 * MUST be atomic: for concurrent claims of the same live key exactly one resolves true.
 * A key is live for `ttlSeconds` after a successful claim; after that it may be claimed again.
 * @typedef {{claim(key: string, ttlSeconds: number): Promise<boolean>|boolean}} ReplayStore
 */

export const REPLAY_SCHEMA = `CREATE TABLE IF NOT EXISTS replay (
  key TEXT PRIMARY KEY NOT NULL,
  exp INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS replay_exp ON replay (exp);`;

const MAX_ENTRIES_DEFAULT = 10000;

/** Per-isolate memory store. Not shared across instances. Fails closed (throws) when full of live keys. */
export function createMemoryReplayStore({ now = Date.now, maxEntries = MAX_ENTRIES_DEFAULT } = {}) {
  const seen = new Map(); // key -> exp (epoch s)
  return {
    claim(key, ttlSeconds) {
      const t = Math.floor(now() / 1000);
      const cur = seen.get(key);
      if (cur !== undefined && cur > t) return false;
      if (seen.size >= maxEntries) {
        for (const [k, e] of seen) if (e <= t) seen.delete(k);
        if (seen.size >= maxEntries) throw new Error('replay store full');
      }
      seen.set(key, t + Math.max(1, Math.ceil(ttlSeconds)));
      return true;
    },
  };
}

/**
 * D1-backed store (strongly consistent). One atomic statement per claim:
 * INSERT ... ON CONFLICT(key) DO UPDATE ... WHERE replay.exp <= now. It changes 1 row when the key was
 * absent or expired (claimed), 0 rows when a live entry exists (replay). Expired rows are purged
 * opportunistically (bounded DELETE) on a fraction of claims.
 * @param {any} db D1Database binding with the REPLAY_SCHEMA (included in D1_SCHEMA) applied
 */
export function createD1ReplayStore(db, { now = Date.now, purgeEvery = 16 } = {}) {
  let n = 0;
  return {
    async claim(key, ttlSeconds) {
      const t = Math.floor(now() / 1000);
      const exp = t + Math.max(1, Math.ceil(ttlSeconds));
      if (n++ % purgeEvery === 0) {
        await db.prepare('DELETE FROM replay WHERE key IN (SELECT key FROM replay WHERE exp <= ? LIMIT 100)').bind(t).run();
      }
      const r = await db.prepare(
        'INSERT INTO replay (key, exp) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET exp = excluded.exp WHERE replay.exp <= ?',
      ).bind(key, exp, t).run();
      if (!r || r.success === false) throw new Error('d1 replay write failed');
      return (r.meta?.changes ?? 0) === 1;
    },
  };
}

/** Adapts a ReplayStore to agent-identity's ReplayCache contract (checkAndStore). */
export function replayCacheFromStore(store) {
  return {
    async checkAndStore(key, expiresAtSec, nowSec) {
      return store.claim(key, Math.max(1, expiresAtSec - nowSec));
    },
  };
}

/** Default store from env bindings: D1 if bound, else memory (per isolate; NOT safe across instances). */
export function defaultReplayStore(env, now) {
  return env && env.AEGISTOR_D1 && typeof env.AEGISTOR_D1.prepare === 'function'
    ? createD1ReplayStore(env.AEGISTOR_D1, { now })
    : null;
}
