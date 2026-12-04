// SPDX-License-Identifier: Apache-2.0
// Encrypted state store on top of @aegistor/sync-client. Plaintext exists only inside this object while unlocked.
import { SyncClient, SyncError, Conflict, Unauthorized, Network, TooLarge, PreconditionRequired, InvalidResponse, TrustVersionConflict, codeOf } from '../../../packages/sync-client/src/index.js';
import { createEnvelopeOpener, FORMAT_VERSION } from '../../../packages/crypto-core/src/index.js';
import { emptyState, encodeState, decodeState, mergeStates } from './expenses.js';

export const EMPTY_STATE = 'EMPTY_STATE';

export function toWire(env) {
  if (env.pad !== 1) throw new SyncError('INVALID_ENVELOPE', 'expected a padded envelope');
  return { v: env.v, alg: env.alg, iv: env.iv, ct: env.ct };
}
export const fromWire = (env) => ({ ...env, pad: 1 });

/** fetch-based transport for the worker (GET/PUT /v1/state, If-Match rev, Bearer token). `fetchFn` and `getToken` injected. */
export function createFetchTransport({ baseUrl, getToken, fetchFn }) {
  const url = `${baseUrl.replace(/\/+$/, '')}/v1/state`;
  const parseRev = (res) => {
    const m = /^\s*(?:W\/)?"?(\d{1,15})"?\s*$/.exec(res.headers.get('etag') ?? '');
    if (!m) throw new InvalidResponse('missing or malformed ETag');
    return Number(m[1]);
  };
  const call = async (init) => {
    const token = getToken();
    if (!token) throw new Unauthorized();
    try {
      return await fetchFn(url, { ...init, cache: 'no-store', credentials: 'omit', referrerPolicy: 'no-referrer', headers: { ...init.headers, authorization: `Bearer ${token}` } });
    } catch { throw new Network(); }
  };
  const httpError = async (res) => {
    if (res.status === 401 || res.status === 403) return new Unauthorized();
    if (res.status === 413) return new TooLarge();
    if (res.status === 428) return new PreconditionRequired();
    if (res.status === 409) {
      let rev = 0;
      try { rev = (await res.json()).rev; } catch { /* leave 0 */ }
      return new Conflict(Number.isSafeInteger(rev) ? rev : 0);
    }
    return new Network(`unexpected status ${res.status}`);
  };
  return {
    async get() {
      const res = await call({ method: 'GET' });
      if (res.status === 404) throw new SyncError(EMPTY_STATE, 'no state on server yet');
      if (!res.ok) throw await httpError(res);
      let envelope;
      try { envelope = await res.json(); } catch { throw new InvalidResponse('body is not JSON'); }
      return { rev: parseRev(res), envelope };
    },
    async put(envelope, { ifMatchRev }) {
      const res = await call({ method: 'PUT', headers: { 'content-type': 'application/json', 'if-match': `"${ifMatchRev}"` }, body: JSON.stringify(envelope) });
      if (!res.ok) throw await httpError(res);
      let rev;
      try { rev = (await res.json()).rev; } catch { throw new InvalidResponse('body is not JSON'); }
      if (!Number.isSafeInteger(rev)) throw new InvalidResponse('bad rev');
      return { rev };
    },
  };
}

/** Local-only transport: ciphertext + rev kept in an injected async key/value storage (no server). */
export function createLocalTransport(storage, key = 'aegistor.local-state') {
  return {
    async get() {
      const raw = await storage.getItem(key);
      if (raw == null) throw new SyncError(EMPTY_STATE, 'no local state yet');
      let v; try { v = JSON.parse(raw); } catch { throw new InvalidResponse('corrupt local state'); }
      return { rev: v.rev, envelope: v.envelope };
    },
    async put(envelope, { ifMatchRev }) {
      const raw = await storage.getItem(key);
      const cur = raw == null ? 0 : JSON.parse(raw).rev;
      if (cur !== ifMatchRev) throw new Conflict(cur);
      await storage.setItem(key, JSON.stringify({ rev: cur + 1, envelope }));
      return { rev: cur + 1 };
    },
  };
}

/** Trust memory (lastSeenRev + digest) in injected storage, compare-and-set versioned and monotonic. */
export function createTrustMemory(storage, key = 'aegistor.trust') {
  const read = async () => { const raw = await storage.getItem(key); return raw == null ? null : JSON.parse(raw); };
  return {
    async load() {
      const s = await read();
      return s ? { lastSeenRev: s.lastSeenRev, digest: s.digest, version: s.version } : { lastSeenRev: null, digest: null, version: 0 };
    },
    async save(next, { expectVersion } = {}) {
      const cur = await read();
      const ver = cur ? cur.version : 0;
      if (expectVersion !== undefined && expectVersion !== ver) throw new TrustVersionConflict();
      if (cur && next.lastSeenRev < cur.lastSeenRev) throw new TrustVersionConflict();
      await storage.setItem(key, JSON.stringify({ lastSeenRev: next.lastSeenRev, digest: next.digest, version: ver + 1 }));
    },
  };
}

/**
 * @param {{session: import('../../../packages/crypto-core/src/index.js').Session, userId: string, transport: object,
 *   memory: object, lock?: Function, sleep?: Function}} o
 */
export function createEncryptedStore({ session, userId, transport, memory, lock, sleep = async () => {} }) {
  let state = null;
  let rev = 0;
  let dirty = false; // local changes not yet acknowledged by the server
  let lastGetRev = 0;
  let mergedResult = null;
  let firstContact = false; // no trust anchor existed on this device and the server already held a vault

  // The worker only reveals the rev on GET; remember it so the merge callback can seal at (server rev + 1).
  const tracked = {
    async get() { const s = await transport.get(); lastGetRev = s.rev; return s; },
    put: (e, o) => transport.put(e, o),
  };
  // crypto-core state envelopes carry a 5th key `pad`, but the worker (isEnvelope) and sync-client (merge result) accept
  // exactly {v, alg, iv, ct}. We always pad, so the wire form drops `pad` and the reader restores pad:1. `pad` is bound
  // into the AEAD AAD, so a server that lies about it only causes an authentication failure.
  const sealAt = async (st, r) => toWire(await session.encryptState(encodeState(st), { rev: r, version: FORMAT_VERSION, padding: true }));
  const openAt = async (env, r) => decodeState(await session.decryptState(fromWire(env), { rev: r, version: FORMAT_VERSION }));
  const innerOpener = createEnvelopeOpener(session, { userId, epoch: session.epoch, version: FORMAT_VERSION });

  const client = new SyncClient({
    transport: tracked, memory, lock, sleep,
    openEnvelope: (env, claimedRev) => innerOpener(fromWire(env), claimedRev),
    async merge(remoteEnv) {
      const remote = await openAt(remoteEnv, lastGetRev);
      mergedResult = { state: mergeStates(remote, state), rev: lastGetRev + 1 };
      return sealAt(mergedResult.state, mergedResult.rev);
    },
  });

  const need = () => { if (state === null) throw new SyncError('LOCKED', 'store is closed'); };

  return {
    get rev() { return rev; },
    get dirty() { return dirty; },
    get isOpen() { return state !== null; },
    /** True when this load was the FIRST ever contact from this device with a non-empty server vault: the server could be showing an old copy. */
    get unverifiedFirstSync() { return firstContact; },
    get state() { need(); return structuredClone(state); },

    /** Pull + authenticate + decrypt. A brand-new vault (empty server) starts at rev 0. Unsynced local edits are merged, not lost. */
    async load() {
      let snap;
      const anchored = (await memory.load()).lastSeenRev !== null;
      try { snap = await client.get(); } catch (e) {
        if (codeOf(e) === EMPTY_STATE) { if (state === null) state = emptyState(); return state; }
        throw e;
      }
      const remote = await openAt(snap.envelope, snap.rev);
      if (!anchored && snap.rev > 0) firstContact = true;
      state = dirty && state ? mergeStates(remote, state) : remote;
      rev = snap.rev;
      return structuredClone(state);
    },

    /** Replace local state with `next` and push it. Offline: queued, `{status:'offline'}`, nothing lost. */
    async save(next) {
      if (state === null) state = emptyState();
      state = next;
      dirty = true;
      const baseRev = rev;
      const envelope = await sealAt(state, baseRev + 1);
      mergedResult = null;
      try {
        const r = await client.push({ envelope, baseRev });
        if (mergedResult) state = mergedResult.state;
        rev = r.rev; dirty = false; client.discard();
        return { status: 'synced', rev };
      } catch (e) {
        if (codeOf(e) === 'NETWORK') { client.enqueue(envelope, { baseRev, replace: true }); return { status: 'offline' }; }
        throw e;
      }
    },

    /** Retry a queued write. */
    async flush() {
      const r = await client.flush();
      if (r && r.status === 'synced') {
        if (mergedResult) state = mergedResult.state;
        rev = r.rev; dirty = false;
      }
      return r ?? { status: 'idle' };
    },

    /** Drop plaintext and close the session. Returns whether unsynced edits were discarded. */
    close() {
      const lost = dirty;
      state = null; dirty = false; mergedResult = null;
      client.discard();
      session.close();
      return { unsyncedChanges: lost };
    },
  };
}
