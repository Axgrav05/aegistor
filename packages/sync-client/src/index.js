// SPDX-License-Identifier: Apache-2.0
/**
 * @aegistor/sync-client
 *
 * Syncs ONE opaque encrypted envelope ({v, alg, iv, ct}) with a server.
 * The client never decrypts. Callers supply merge logic (decrypt, merge,
 * re-encrypt) through the `merge` callback.
 *
 * Trust model: the client persists `{lastSeenRev, digest}` in `memory`.
 * Every server read is checked against it. Trust state only advances after
 * a read passes checks or a write is acknowledged by the server.
 */

/** @typedef {Record<string, unknown>} Envelope */
/** @typedef {{rev: number, envelope: Envelope, etag?: string}} Snapshot */
/** @typedef {{lastSeenRev: number|null, digest: string|null}} TrustState */
/**
 * @typedef {object} Transport
 * @property {() => Promise<Snapshot>} get
 * @property {(envelope: Envelope, opts: {ifMatchRev: number}) => Promise<{rev: number}>} put
 */
/**
 * @typedef {object} Memory
 * @property {() => Promise<TrustState|null|undefined>} load
 * @property {(state: TrustState, opts?: {expectVersion?: unknown}) => Promise<void>} save
 *   `load()` may also return a `version` (any opaque value). The client passes
 *   it back as `expectVersion`; a Memory that supports compare-and-set MUST
 *   throw a `TrustVersionConflict` (code TRUST_VERSION_CONFLICT) if the stored
 *   version differs. It SHOULD also refuse to lower `lastSeenRev`.
 */
/** @typedef {(remote: Envelope, local: Envelope) => Promise<Envelope>} MergeFn */

/**
 * Base class for every error this module throws. `code` is stable and is what
 * transports should match on when they throw their own errors.
 */
export class SyncError extends Error {
  /**
   * @param {string} code
   * @param {string} message
   * @param {Record<string, unknown>} [details]
   */
  constructor(code, message, details = {}) {
    super(message);
    this.name = new.target.name;
    this.code = code;
    Object.assign(this, details);
  }
}

/** Server rejected a write because its revision moved. Carries the current rev. */
export class Conflict extends SyncError {
  /** @param {number} currentRev */
  constructor(currentRev) {
    super('CONFLICT', `conflict: server is at rev ${currentRev}`, { currentRev });
  }
}

/** Server refused an unconditional write (HTTP 428). */
export class PreconditionRequired extends SyncError {
  constructor() {
    super('PRECONDITION_REQUIRED', 'server requires a conditional write (If-Match)');
  }
}

/** Envelope exceeds the server size cap (HTTP 413). */
export class TooLarge extends SyncError {
  constructor() {
    super('TOO_LARGE', 'envelope exceeds server size limit');
  }
}

/** Credentials rejected. */
export class Unauthorized extends SyncError {
  constructor() {
    super('UNAUTHORIZED', 'unauthorized');
  }
}

/** Transport could not reach the server (offline, DNS, timeout). */
export class Network extends SyncError {
  /** @param {string} [message] */
  constructor(message = 'network unavailable') {
    super('NETWORK', message);
  }
}

/** Server revision is older than, or the same revision with different content than, the locally trusted state. */
export class RollbackDetected extends SyncError {
  /** @param {{reason: string, serverRev: number, lastSeenRev: number}} details */
  constructor(details) {
    super('ROLLBACK_DETECTED', `rollback detected: ${details.reason}`, details);
  }
}

/** A conflict occurred and no `merge` callback was configured. */
export class MergeRequired extends SyncError {
  /** @param {{currentRev: number, local: Envelope}} details */
  constructor(details) {
    super('MERGE_REQUIRED', `merge required at rev ${details.currentRev}`, details);
  }
}

/** Bounded retries on conflict were used up. */
export class RetriesExhausted extends SyncError {
  /** @param {{attempts: number, lastError: unknown}} details */
  constructor(details) {
    super('RETRIES_EXHAUSTED', `gave up after ${details.attempts} attempts`, details);
  }
}

/** Transport returned a malformed snapshot. */
export class InvalidResponse extends SyncError {
  /** @param {string} message */
  constructor(message) {
    super('INVALID_RESPONSE', message);
  }
}

/** Caller did not say which server revision the envelope was built from. */
export class BaseRevRequired extends SyncError {
  constructor() {
    super('BASE_REV_REQUIRED', 'push/enqueue requires {envelope, baseRev}: the server rev the envelope was built from');
  }
}

/** Memory compare-and-set failed: another writer changed the trust state. */
export class TrustVersionConflict extends SyncError {
  constructor() {
    super('TRUST_VERSION_CONFLICT', 'trust state changed concurrently');
  }
}

/** Server rev jumped further than `maxRevJump` and `acceptJump` did not approve. */
export class TrustJumpError extends SyncError {
  /** @param {{lastSeenRev: number, serverRev: number, jump: number, maxRevJump: number}} details */
  constructor(details) {
    super('TRUST_JUMP', `server rev jumped by ${details.jump} (max ${details.maxRevJump})`, details);
  }
}

/** `verifyEnvelopeRev` rejected the rev bound inside the envelope. */
export class EnvelopeRevMismatch extends SyncError {
  /** @param {{serverRev: number}} details */
  constructor(details) {
    super('ENVELOPE_REV_MISMATCH', `envelope does not bind server rev ${details.serverRev}`, details);
  }
}

/** The merge callback returned something that is not a {v, alg, iv, ct} envelope. */
export class InvalidMergeResult extends SyncError {
  /** @param {string} message */
  constructor(message) {
    super('INVALID_MERGE_RESULT', message);
  }
}

/** @param {unknown} err @returns {string|undefined} */
export function codeOf(err) {
  return err && typeof err === 'object' && typeof (/** @type {any} */ (err).code) === 'string'
    ? /** @type {any} */ (err).code
    : undefined;
}

/** @param {unknown} v */
function isObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

/**
 * Deterministic JSON with sorted keys, so equal envelopes hash equally.
 * @param {unknown} value
 * @returns {string}
 */
export function canonicalJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  const keys = Object.keys(value)
    .filter((k) => /** @type {any} */ (value)[k] !== undefined)
    .sort();
  return `{${keys
    .map((k) => `${JSON.stringify(k)}:${canonicalJson(/** @type {any} */ (value)[k])}`)
    .join(',')}}`;
}

/**
 * SHA-256 over the canonical JSON of an envelope, as lowercase hex.
 * @param {Envelope} envelope
 * @returns {Promise<string>}
 */
export async function digestEnvelope(envelope) {
  const bytes = new TextEncoder().encode(canonicalJson(envelope));
  const buf = await globalThis.crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, '0')).join('');
}

/**
 * @typedef {object} BackoffOptions
 * @property {number} [baseMs=250]
 * @property {number} [factor=2]
 * @property {number} [maxMs=10000]
 * @property {() => number} [random=Math.random] returns [0, 1)
 */

/**
 * Exponential backoff with "equal jitter": the delay for attempt n is drawn
 * from [cap/2, cap), where cap = min(maxMs, baseMs * factor^(n-1)).
 * @param {number} attempt 1-based index of the failed attempt
 * @param {BackoffOptions} [opts]
 * @returns {number} milliseconds
 */
export function backoffDelay(attempt, opts = {}) {
  const { baseMs = 250, factor = 2, maxMs = 10_000, random = Math.random } = opts;
  if (!Number.isInteger(attempt) || attempt < 1) throw new RangeError('attempt must be an integer >= 1');
  const cap = Math.min(maxMs, baseMs * factor ** (attempt - 1));
  return cap / 2 + (random() * cap) / 2;
}

const ENVELOPE_KEYS = ['alg', 'ct', 'iv', 'v'];

/** @param {unknown} env */
function assertEnvelopeShape(env) {
  if (!isObject(env)) throw new InvalidMergeResult('merge must return an envelope object');
  const e = /** @type {Record<string, unknown>} */ (env);
  const keys = Object.keys(e).sort();
  const base = keys.filter((k) => k !== 'pad');
  const padOk = !keys.includes('pad') || e.pad === 0 || e.pad === 1;
  if (base.length !== 4 || base.some((k, i) => k !== ENVELOPE_KEYS[i]) || !padOk) {
    throw new InvalidMergeResult('merge result must have exactly the keys {v, alg, iv, ct} plus optional pad (0|1)');
  }
  if (typeof e.alg !== 'string' || typeof e.iv !== 'string' || typeof e.ct !== 'string') {
    throw new InvalidMergeResult('merge result alg, iv and ct must be strings');
  }
  if (typeof e.v !== 'string' && !Number.isSafeInteger(e.v)) {
    throw new InvalidMergeResult('merge result v must be a string or integer');
  }
}

const defaultSleep = (/** @type {number} */ ms) => new Promise((resolve) => setTimeout(resolve, ms));

/**
 * @typedef {object} SyncClientOptions
 * @property {Transport} transport
 * @property {Memory} memory
 * @property {MergeFn} [merge] required for automatic conflict resolution
 * @property {number} [maxAttempts=5] total PUT attempts per push
 * @property {BackoffOptions} [backoff]
 * @property {() => number} [clock=Date.now]
 * @property {(ms: number) => Promise<void>} [sleep]
 * @property {number} [maxRevJump=1000] largest rev advance trusted without `acceptJump`
 * @property {(info: {lastSeenRev: number, serverRev: number, jump: number}) => boolean|Promise<boolean>} [acceptJump]
 * @property {(envelope: Envelope, serverRev: number) => boolean|Promise<boolean>} [verifyEnvelopeRev]
 *   cross-check hook: decrypt and compare the AAD-bound rev; return false to reject
 * @property {(envelope: Envelope, claimedRev: number) => Promise<{rev: number}|number>|{rev: number}|number} [openEnvelope]
 *   authenticating cross-check (crypto-core `createEnvelopeOpener`). Must authenticate the envelope
 *   (AEAD) and return the rev bound in its AAD; throw or return a different rev to reject. Runs on
 *   every pull, including first use, and on every acknowledged write, BEFORE trust advances.
 * @property {<T>(fn: () => Promise<T>) => Promise<T>} [lock]
 *   wraps every trust read-modify-write; supply Web Locks
 *   (`(fn) => navigator.locks.request('aegistor-trust', fn)`) for cross-tab safety
 */

export class SyncClient {
  /** @type {Transport} */
  #transport;
  /** @type {Memory} */
  #memory;
  /** @type {MergeFn|undefined} */
  #merge;
  /** @type {number} */
  #maxAttempts;
  /** @type {BackoffOptions} */
  #backoff;
  /** @type {() => number} */
  #clock;
  /** @type {(ms: number) => Promise<void>} */
  #sleep;
  /** @type {{envelope: Envelope, baseRev: number, queuedAt: number}|null} */
  #pending = null;
  #maxRevJump;
  /** @type {SyncClientOptions['acceptJump']} */
  #acceptJump;
  /** @type {SyncClientOptions['verifyEnvelopeRev']} */
  #verifyEnvelopeRev;
  /** @type {SyncClientOptions['openEnvelope']} */
  #openEnvelope;
  /** @type {SyncClientOptions['lock']} */
  #lock;
  /** @type {Promise<unknown>} */
  #trustTail = Promise.resolve();

  /** @param {SyncClientOptions} opts */
  constructor(opts) {
    const { transport, memory, merge, maxAttempts = 5, backoff = {}, clock = Date.now, sleep = defaultSleep, maxRevJump = 1000, acceptJump, verifyEnvelopeRev, openEnvelope, lock } = opts;
    if (typeof transport?.get !== 'function' || typeof transport?.put !== 'function') {
      throw new TypeError('transport must provide get() and put()');
    }
    if (typeof memory?.load !== 'function' || typeof memory?.save !== 'function') {
      throw new TypeError('memory must provide load() and save()');
    }
    if (merge !== undefined && typeof merge !== 'function') throw new TypeError('merge must be a function');
    if (!Number.isInteger(maxAttempts) || maxAttempts < 1) throw new RangeError('maxAttempts must be an integer >= 1');
    this.#transport = transport;
    this.#memory = memory;
    if (!Number.isSafeInteger(maxRevJump) || maxRevJump < 0) throw new RangeError('maxRevJump must be a non-negative integer');
    this.#maxRevJump = maxRevJump;
    this.#acceptJump = acceptJump;
    this.#verifyEnvelopeRev = verifyEnvelopeRev;
    if (openEnvelope !== undefined && typeof openEnvelope !== 'function') throw new TypeError('openEnvelope must be a function');
    this.#openEnvelope = openEnvelope;
    this.#lock = lock;
    this.#merge = merge;
    this.#maxAttempts = maxAttempts;
    this.#backoff = backoff;
    this.#clock = clock;
    this.#sleep = sleep;
  }

  /**
   * Fetch the server snapshot after rollback checks. Trust state advances only
   * when the snapshot passes. Safe to call concurrently: trust updates are
   * serialized and never regress.
   * @returns {Promise<Snapshot>}
   */
  async get() {
    // The floor is what we trusted BEFORE asking, so a slow read that was
    // overtaken by a newer concurrent read is not mistaken for a rollback.
    const floor = await this.#serial(() => this.#loadTrust());
    const snap = await this.#transport.get();
    if (!snap || !Number.isSafeInteger(snap.rev) || snap.rev < 0 || !isObject(snap.envelope)) {
      throw new InvalidResponse('transport returned a malformed snapshot');
    }
    const digest = await digestEnvelope(snap.envelope);
    if (this.#verifyEnvelopeRev && !(await this.#verifyEnvelopeRev(snap.envelope, snap.rev))) {
      throw new EnvelopeRevMismatch({ serverRev: snap.rev });
    }
    await this.#authenticateRev(snap.envelope, snap.rev);
    await this.#serial(() => this.#observe(snap.rev, digest, floor));
    return snap;
  }

  /**
   * Write a local envelope with optimistic concurrency.
   *
   * `baseRev` is the server rev the envelope was built from (the rev of the
   * snapshot the caller read). It is sent as `ifMatchRev` unchanged, so if the
   * server moved since that read the server answers CONFLICT and `merge` runs.
   * push() never re-reads a base on its own for the first attempt.
   *
   * On Conflict: refetch, call `merge(remote, local)`, and retry with jittered
   * backoff, up to `maxAttempts` PUTs. Without `merge`, throws MergeRequired.
   * Network, Unauthorized, TooLarge and PreconditionRequired are not retried.
   *
   * @param {{envelope: Envelope, baseRev: number}} args
   * @returns {Promise<{rev: number, envelope: Envelope, attempts: number}>}
   */
  async push(args) {
    const local = args?.envelope;
    const baseRev = args?.baseRev;
    if (!Number.isSafeInteger(baseRev) || /** @type {number} */ (baseRev) < 0) throw new BaseRevRequired();
    if (!isObject(local)) throw new TypeError('envelope must be an object');

    let ifMatchRev = /** @type {number} */ (baseRev);
    let envelope = local;
    for (let attempt = 1; ; attempt++) {
      try {
        const { rev } = await this.#transport.put(envelope, { ifMatchRev });
        // Acknowledged by the server: only now does trust advance.
        await this.#authenticateRev(envelope, rev);
        const digest = await digestEnvelope(envelope);
        await this.#serial(() => this.#acknowledge(rev, digest));
        return { rev, envelope, attempts: attempt };
      } catch (err) {
        if (codeOf(err) !== 'CONFLICT') throw err;
        if (!this.#merge) throw new MergeRequired({ currentRev: /** @type {any} */ (err).currentRev, local });
        if (attempt >= this.#maxAttempts) throw new RetriesExhausted({ attempts: attempt, lastError: err });
        const base = await this.get();
        const merged = await this.#merge(base.envelope, local);
        assertEnvelopeShape(merged);
        envelope = merged;
        ifMatchRev = base.rev;
        await this.#sleep(backoffDelay(attempt, this.#backoff));
      }
    }
  }

  /**
   * Store one pending write for later delivery. Single slot.
   * @param {Envelope} envelope
   * @param {{baseRev: number, replace?: boolean}} opts baseRev: server rev the envelope was built from
   * @returns {{queuedAt: number}}
   */
  enqueue(envelope, opts) {
    if (!isObject(envelope)) throw new TypeError('envelope must be an object');
    const baseRev = opts?.baseRev;
    if (!Number.isSafeInteger(baseRev) || /** @type {number} */ (baseRev) < 0) throw new BaseRevRequired();
    if (this.#pending && !opts.replace) {
      throw new SyncError('PENDING_EXISTS', 'a pending write already exists; pass {replace: true} to overwrite it');
    }
    const queuedAt = this.#clock();
    this.#pending = { envelope, baseRev: /** @type {number} */ (baseRev), queuedAt };
    return { queuedAt };
  }

  /** @returns {{envelope: Envelope, queuedAt: number}|null} */
  get pending() {
    return this.#pending;
  }

  /** Drop the pending write without sending it. */
  discard() {
    this.#pending = null;
  }

  /**
   * Try to deliver the pending write. The pending write is kept on every
   * failure, so nothing is lost. Returns null when nothing is pending.
   * @returns {Promise<null | {status: 'synced', rev: number, envelope: Envelope, attempts: number} | {status: 'offline', queuedAt: number}>}
   */
  async flush() {
    if (!this.#pending) return null;
    const entry = this.#pending;
    const { envelope, baseRev, queuedAt } = entry;
    try {
      const result = await this.push({ envelope, baseRev });
      // Only clear if nobody replaced/discarded the entry while we were awaiting.
      if (this.#pending === entry) this.#pending = null;
      return { status: 'synced', ...result };
    } catch (err) {
      if (codeOf(err) === 'NETWORK') return { status: 'offline', queuedAt };
      throw err;
    }
  }

  /**
   * With `openEnvelope`: the rev authenticated inside the envelope must equal
   * the rev the server claims. Throws EnvelopeRevMismatch otherwise.
   * @param {Envelope} envelope @param {number} claimedRev
   */
  async #authenticateRev(envelope, claimedRev) {
    if (!this.#openEnvelope) return;
    let authenticated;
    try {
      const r = await this.#openEnvelope(envelope, claimedRev);
      authenticated = typeof r === 'number' ? r : r?.rev;
    } catch (cause) {
      throw new EnvelopeRevMismatch({ serverRev: claimedRev, cause });
    }
    if (authenticated !== claimedRev) throw new EnvelopeRevMismatch({ serverRev: claimedRev, authenticatedRev: authenticated });
  }

  /**
   * Run `fn` as one trust critical section: serialized in-process, and inside
   * the injected cross-tab `lock` when present.
   * @template T
   * @param {() => Promise<T>} fn
   * @returns {Promise<T>}
   */
  #serial(fn) {
    const run = this.#trustTail.then(() => (this.#lock ? this.#lock(fn) : fn()));
    this.#trustTail = run.catch(() => {});
    return run;
  }

  /** @returns {Promise<TrustState & {version?: unknown}>} */
  async #loadTrust() {
    const s = /** @type {any} */ (await this.#memory.load());
    if (s == null) return { lastSeenRev: null, digest: null, version: undefined };
    // A versioned Memory may return an empty state as {lastSeenRev: null, digest: null, version}.
    if (s.lastSeenRev === null && s.digest === null) return { lastSeenRev: null, digest: null, version: s.version };
    if (!Number.isSafeInteger(s.lastSeenRev) || typeof s.digest !== 'string') {
      throw new SyncError('TRUST_STATE_CORRUPT', 'stored trust state is malformed; refusing to continue');
    }
    return { lastSeenRev: s.lastSeenRev, digest: s.digest, version: s.version };
  }

  /**
   * Compare-and-set loop: `decide(trust)` returns the next state or null (no
   * change). Retries when the Memory reports a version conflict.
   * @param {(t: TrustState & {version?: unknown}) => Promise<TrustState|null>} decide
   */
  async #update(decide) {
    for (let i = 0; ; i++) {
      const trust = await this.#loadTrust();
      const next = await decide(trust);
      if (!next) return;
      try {
        await this.#memory.save(next, { expectVersion: trust.version });
        return;
      } catch (err) {
        if (codeOf(err) !== 'TRUST_VERSION_CONFLICT' || i >= 4) throw err;
      }
    }
  }

  /** @param {number|null} last @param {number} serverRev */
  async #checkJump(last, serverRev) {
    if (last === null) return;
    const jump = serverRev - last;
    if (jump <= this.#maxRevJump) return;
    const info = { lastSeenRev: last, serverRev, jump };
    if (this.#acceptJump && (await this.#acceptJump(info)) === true) return;
    throw new TrustJumpError({ ...info, maxRevJump: this.#maxRevJump });
  }

  /**
   * @param {number} rev @param {string} digest
   * @param {TrustState} floor trust as it stood before the read was issued
   */
  #observe(rev, digest, floor) {
    return this.#update(async (trust) => {
      if (floor.lastSeenRev !== null) {
        if (rev < floor.lastSeenRev) {
          throw new RollbackDetected({ reason: 'older-revision', serverRev: rev, lastSeenRev: floor.lastSeenRev });
        }
        if (rev === floor.lastSeenRev && digest !== floor.digest) {
          throw new RollbackDetected({
            reason: 'same-revision-different-content',
            serverRev: rev,
            lastSeenRev: floor.lastSeenRev,
          });
        }
      }
      const last = trust.lastSeenRev;
      if (last !== null) {
        // rev >= floor here. Below current trust means a concurrent update
        // overtook this (still legitimate) read: do not regress trust.
        if (rev < last) return null;
        if (rev === last) {
          if (digest !== trust.digest) {
            throw new RollbackDetected({ reason: 'same-revision-different-content', serverRev: rev, lastSeenRev: last });
          }
          return null;
        }
      }
      await this.#checkJump(last, rev);
      return { lastSeenRev: rev, digest };
    });
  }

  /** @param {number} rev @param {string} digest */
  #acknowledge(rev, digest) {
    return this.#update(async (trust) => {
      if (trust.lastSeenRev !== null && rev <= trust.lastSeenRev) return null;
      await this.#checkJump(trust.lastSeenRev, rev);
      return { lastSeenRev: rev, digest };
    });
  }
}
