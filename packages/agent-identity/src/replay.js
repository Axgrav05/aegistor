// SPDX-License-Identifier: Apache-2.0
import { AgentIdentityError } from './errors.js';

/**
 * Replay cache contract: `checkAndStore(key, expiresAtSec, nowSec, scope?)` must be ATOMIC and
 * resolve true if the key was fresh (now stored) or false if already seen. `scope` is
 * `{signatureAgent, keyid}` so implementations can enforce per-agent / per-key quotas.
 * An entry is live while `expiresAtSec > nowSec`.
 * @typedef {{ checkAndStore(key: string, expiresAtSec: number, nowSec: number, scope?: {signatureAgent: string, keyid: string}): Promise<boolean>|boolean }} ReplayCache
 */

/**
 * In-memory replay cache. Single process only; use a shared store for multiple instances.
 * Fails closed: if full of unexpired entries (or a per-agent / per-key quota is hit) it throws
 * instead of evicting (eviction would let an attacker flush the cache and replay).
 * Expired entries are reclaimed from an expiry-ordered min-heap, so a call is O(log n)
 * amortized, never a full scan.
 * @param {{maxEntries?: number, maxPerAgent?: number, maxPerKey?: number}} [opts]
 * @returns {ReplayCache}
 */
export function createMemoryReplayCache({ maxEntries = 10000, maxPerAgent = 2000, maxPerKey = 1000 } = {}) {
  /** @type {Map<string, {exp: number, agent: string, kid: string}>} */
  const seen = new Map();
  /** @type {Array<{exp: number, key: string, e: any}>} binary min-heap on exp */
  const heap = [];
  /** @type {Map<string, number>} */ const perAgent = new Map();
  /** @type {Map<string, number>} */ const perKey = new Map();

  /** @param {Map<string, number>} m @param {string} k @param {number} d */
  const bump = (m, k, d) => { const n = (m.get(k) ?? 0) + d; if (n <= 0) m.delete(k); else m.set(k, n); };
  const up = (/** @type {number} */ i) => {
    while (i > 0) {
      const p = (i - 1) >> 1;
      if (heap[p].exp <= heap[i].exp) break;
      [heap[p], heap[i]] = [heap[i], heap[p]]; i = p;
    }
  };
  const down = (/** @type {number} */ i) => {
    for (;;) {
      let m = i; const l = 2 * i + 1; const r = l + 1;
      if (l < heap.length && heap[l].exp < heap[m].exp) m = l;
      if (r < heap.length && heap[r].exp < heap[m].exp) m = r;
      if (m === i) break;
      [heap[m], heap[i]] = [heap[i], heap[m]]; i = m;
    }
  };
  /** @param {any} e @param {string} key */
  const drop = (e, key) => {
    if (seen.get(key) !== e) return;
    seen.delete(key); bump(perAgent, e.agent, -1); bump(perKey, `${e.agent}\n${e.kid}`, -1);
  };
  /** @param {number} nowSec */
  const expire = (nowSec) => {
    while (heap.length && heap[0].exp <= nowSec) {
      const top = /** @type {any} */ (heap[0]);
      const last = /** @type {any} */ (heap.pop());
      if (heap.length) { heap[0] = last; down(0); }
      drop(top.e, top.key);
    }
  };

  return {
    checkAndStore(key, expiresAtSec, nowSec, scope) {
      expire(nowSec);
      const old = seen.get(key);
      if (old !== undefined && old.exp > nowSec) return false;
      const agent = scope?.signatureAgent ?? '';
      const kid = scope?.keyid ?? '';
      if (seen.size >= maxEntries) throw new AgentIdentityError('replay-cache-full');
      if ((perAgent.get(agent) ?? 0) >= maxPerAgent) throw new AgentIdentityError('replay-quota-agent');
      if ((perKey.get(`${agent}\n${kid}`) ?? 0) >= maxPerKey) throw new AgentIdentityError('replay-quota-key');
      const e = { exp: expiresAtSec, agent, kid };
      seen.set(key, e); bump(perAgent, agent, 1); bump(perKey, `${agent}\n${kid}`, 1);
      heap.push({ exp: expiresAtSec, key, e }); up(heap.length - 1);
      return true;
    },
  };
}
