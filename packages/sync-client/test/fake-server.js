// SPDX-License-Identifier: Apache-2.0
// In-memory fake server and trust memory for tests. Synthetic data only.
import { Conflict, PreconditionRequired, TooLarge, TrustVersionConflict } from '../src/index.js';

/**
 * @param {{envelope?: object, maxBytes?: number}} [opts]
 */
export function createFakeServer({ envelope = null, maxBytes = 4096 } = {}) {
  let rev = envelope ? 1 : 0;
  let current = envelope ? structuredClone(envelope) : null;
  /** @type {{op: 'get'|'put', error: unknown}[]} */
  const failures = [];
  const log = { gets: 0, puts: [] };

  const takeFailure = (op) => {
    const i = failures.findIndex((f) => f.op === op);
    if (i >= 0) throw failures.splice(i, 1)[0].error;
  };

  return {
    log,
    /** Runs before each put's checks; use to simulate another device writing. */
    beforePut: /** @type {null | (() => void)} */ (null),
    get rev() {
      return rev;
    },
    get envelope() {
      return current && structuredClone(current);
    },
    /** Simulates another device writing, bumping the rev. */
    externalWrite(next) {
      rev++;
      current = structuredClone(next);
    },
    /** Tampers with stored state (compromised server). */
    setState(newRev, next) {
      rev = newRev;
      current = structuredClone(next);
    },
    /** Make the next call of `op` throw `error`. */
    failNext(op, error) {
      failures.push({ op, error });
    },
    /** @returns {Promise<{rev: number, envelope: object, etag: string}>} */
    async get() {
      log.gets++;
      takeFailure('get');
      if (current === null) throw new Error('fake server is empty');
      return { rev, envelope: structuredClone(current), etag: `"${rev}"` };
    },
    /** @returns {Promise<{rev: number}>} */
    async put(next, { ifMatchRev } = {}) {
      log.puts.push({ envelope: structuredClone(next), ifMatchRev });
      takeFailure('put');
      if (this.beforePut) this.beforePut();
      if (ifMatchRev === undefined) throw new PreconditionRequired();
      if (Buffer.byteLength(JSON.stringify(next)) > maxBytes) throw new TooLarge();
      if (ifMatchRev !== rev) throw new Conflict(rev);
      rev++;
      current = structuredClone(next);
      return { rev };
    },
  };
}

/**
 * In-memory trust store. `failSave` makes save() reject.
 * @param {{lastSeenRev: number|null, digest: string|null}|null} [initial]
 */
export function createMemory(initial = null, { failSave = false, onLoad = null } = {}) {
  let state = initial ? structuredClone(initial) : null;
  let version = 0;
  const saves = [];
  return {
    saves,
    get state() {
      return state && structuredClone(state);
    },
    get version() {
      return version;
    },
    async load() {
      const snapshot = state ? { ...structuredClone(state), version } : { lastSeenRev: null, digest: null, version };
      if (onLoad) await onLoad();
      return snapshot;
    },
    /** Compare-and-set + monotonic: a stale or lower write is refused. */
    async save(next, { expectVersion } = {}) {
      if (failSave) throw new Error('storage unavailable');
      if (expectVersion !== undefined && expectVersion !== version) throw new TrustVersionConflict();
      if (state && next.lastSeenRev < state.lastSeenRev) throw new TrustVersionConflict();
      state = structuredClone(next);
      version++;
      saves.push(structuredClone(next));
    },
  };
}

/** Synthetic opaque envelope. */
export function envelope(tag, rev = 0) {
  return { v: 1, alg: 'AES-GCM', iv: `iv-${tag}-${rev}`, ct: `ct-${tag}` };
}
