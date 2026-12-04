// SPDX-License-Identifier: UNLICENSED
// Application controller: vault lifecycle, auto-lock, expenses, receipts. All browser APIs are injected.
import { startOnboarding, unlockVault, availableMethods } from './vault.js';
import { createAutoLock } from './autolock.js';
import { createEncryptedStore, createFetchTransport, createLocalTransport, createTrustMemory } from './sync.js';
import { addExpense, editExpense, listExpenses, totalCents } from './expenses.js';
import { startReceipt, expenseFromConfirmed } from './receipt-flow.js';
import { DEFAULT_AUTO_LOCK_MS, parseWorkerOrigin } from './config.js';
import { redeemPairCode, createPairLink } from './pairing.js';

export const RECORD_KEY = 'aegistor.vault';

export class AppError extends Error {
  /** @param {'LOCKED'|'ALREADY_SET_UP'|'NO_VAULT'|'TOKEN_MISSING'|'TOKEN_REJECTED'} code */
  constructor(code, message) { super(message); this.name = 'AppError'; this.code = code; }
}

export const TOKEN_MESSAGE = 'Worker token missing or rejected. Paste your token and try again.';
export const UNLOCK_MESSAGE = 'Unlock failed. Check your recovery key, passphrase or passkey and try again.';
const isUnauthorized = (e) => e?.code === 'UNAUTHORIZED';

/** User-facing text for an error. Token problems are specific; every other unlock failure is one uniform message (no oracle). */
export function describeUnlockError(e) {
  if (e?.code === 'TOKEN_MISSING' || e?.code === 'TOKEN_REJECTED') return TOKEN_MESSAGE;
  if (e?.code === 'LOCKED' || e?.code === 'NO_VAULT') return e.message;
  if (e?.code === 'NETWORK') return 'Could not reach the worker. Check your connection and try again.';
  return UNLOCK_MESSAGE;
}

/**
 * @param {{storage: {getItem: Function, setItem: Function, removeItem: Function}, credentials?: object, fetchFn?: Function,
 *   workerOrigin?: string|null, appOrigin?: string, rpId?: string, userId?: string, deviceId?: string, autoLockMs?: number,
 *   setTimer?: Function, clearTimer?: Function, random?: Function, now?: () => number, onLocked?: (info: object) => void,
 *   lock?: Function, sleep?: Function}} deps
 */
export function createApp(deps) {
  const { storage, credentials, fetchFn, appOrigin = null, rpId = 'localhost', userId = 'owner', deviceId = 'web-1', autoLockMs = DEFAULT_AUTO_LOCK_MS,
    setTimer, clearTimer, random, now = Date.now, onLocked = () => {}, lock, sleep } = deps;
  const workerOrigin = deps.workerOrigin == null ? null : parseWorkerOrigin(deps.workerOrigin);
  if (deps.workerOrigin != null && workerOrigin === null) throw new RangeError('invalid worker origin');

  let record = null;
  let store = null;
  let token = null; // bearer token: memory ONLY (never storage/URL). Survives lock; cleared by forget(), any 401, or page unload
  const autolock = createAutoLock({
    timeoutMs: autoLockMs, setTimer, clearTimer,
    onLock: (reason) => { const info = closeStore(); onLocked({ reason, ...info }); }, // key material goes; the API token stays
  });

  function closeStore() {
    if (!store) return { unsyncedChanges: false };
    const info = store.close();
    store = null;
    return info;
  }
  const requireOpen = () => { if (!store || !store.isOpen) throw new AppError('LOCKED', 'app is locked'); autolock.touch(); return store; };

  function openStore(session) {
    // With a worker configured the fetch transport is ALWAYS used (no silent fallback to local state); set the token before unlock.
    const transport = workerOrigin
      ? createFetchTransport({ baseUrl: workerOrigin, getToken: () => token, fetchFn: async (...a) => { const r = await fetchFn(...a); if (r.status === 401) token = null; return r; } })
      : createLocalTransport(storage);
    store = createEncryptedStore({ session, userId: record.userId, transport, memory: createTrustMemory(storage), lock, sleep });
    autolock.start();
  }

  return {
    get status() { return store ? 'unlocked' : record ? 'locked' : 'no-vault'; },
    get methods() { return record ? availableMethods(record) : null; },
    get usingWorker() { return !!workerOrigin; },

    /** Load the stored vault record, if any. */
    async init() {
      const raw = await storage.getItem(RECORD_KEY);
      record = raw == null ? null : JSON.parse(raw);
      return this.status;
    },

    get hasToken() { return token !== null; },

    /**
     * Redeems a one-time pairing code and keeps the resulting token in memory only (never storage). Carries no key material.
     * @returns {Promise<{scope: string}>} throws PairError
     */
    async redeemPairing(code) {
      const r = await redeemPairCode({ fetchFn, workerOrigin, code });
      token = r.token;
      return { scope: r.scope };
    },

    /** "Add a device": needs an unlocked app holding an admin token. Returns {link, expires, scope}; throws PairError (NOT_ADMIN, ...). */
    async createPairLink({ scope = 'rw', ttlSeconds = 600 } = {}) {
      requireOpen();
      if (!appOrigin) throw new RangeError('appOrigin not configured');
      try { return await createPairLink({ fetchFn, workerOrigin, appOrigin, token, scope, ttlSeconds }); } catch (e) {
        if (e?.code === 'TOKEN_REJECTED') token = null; // 401: the token is dead
        throw e;
      }
    },

    setToken(t) { token = typeof t === 'string' && t ? t : null; },

    /** Onboarding step 1: see vault.startOnboarding. Step 2 is `finish.confirm(typedKey)`. */
    async beginOnboarding({ passphrase, passkey = false, passkeyLabel = 'This device', userName = 'Aegistor owner' } = {}) {
      if (record) throw new AppError('ALREADY_SET_UP', 'a vault already exists');
      if (workerOrigin && !token) throw new AppError('TOKEN_MISSING', TOKEN_MESSAGE); // before anything is created
      const ob = await startOnboarding({
        userId, deviceId, passphrase, random,
        passkey: passkey && credentials ? { credentials, rpId, rpName: 'Aegistor', userName, label: passkeyLabel } : undefined,
        save: async (rec) => { await storage.setItem(RECORD_KEY, JSON.stringify(rec)); },
      });
      return {
        recoveryKey: ob.recoveryKey, passkey: ob.passkey,
        abort: () => ob.abort(),
        confirm: async (typed) => {
          const { session, record: rec } = await ob.confirm(typed);
          record = rec;
          openStore(session);
          try { await store.load(); } catch (e) { closeStore(); autolock.stop(); { if (isUnauthorized(e)) token = null; throw isUnauthorized(e) ? new AppError('TOKEN_REJECTED', TOKEN_MESSAGE) : e; } }
          return this.status;
        },
      };
    },

    /** Unlock with passkey and/or recovery key and/or passphrase. */
    async unlock({ usePasskey = false, recoveryKey, passphrase } = {}) {
      if (!record) throw new AppError('NO_VAULT', 'no vault');
      if (store) return 'unlocked';
      if (workerOrigin && !token) throw new AppError('TOKEN_MISSING', TOKEN_MESSAGE);
      const { session, type } = await unlockVault({
        record, random, recoveryKey, passphrase,
        passkey: usePasskey && credentials ? { credentials, rpId } : undefined,
      });
      openStore(session);
      try { await store.load(); } catch (e) { closeStore(); autolock.stop(); { if (isUnauthorized(e)) token = null; throw isUnauthorized(e) ? new AppError('TOKEN_REJECTED', TOKEN_MESSAGE) : e; } }
      return type;
    },

    /** "Sign out / forget this device": locks (key material cleared) AND drops the API token. */
    forget() { autolock.lock('forget'); token = null; },

    /** Manual lock. Clears the session and plaintext state. The memory-only API token is kept (see forget()). */
    lock(reason = 'manual') { autolock.lock(reason); },
    /** Call on any user input. */
    activity() { autolock.touch(); },

    async sync() { const s = requireOpen(); await s.load(); return s.flush(); },

    list(filter) { return listExpenses(requireOpen().state, filter); },
    total() { return totalCents(requireOpen().state); },
    async add(fields) {
      const s = requireOpen();
      const { state, expense } = addExpense(s.state, fields, { now });
      return { expense, sync: await s.save(state) };
    },
    async edit(id, patch) {
      const s = requireOpen();
      const { state, expense } = editExpense(s.state, id, patch, { now });
      return { expense, sync: await s.save(state) };
    },

    /** Receipt step 1: parse. Returns a draft; nothing is saved. */
    parseReceipt(text) { requireOpen(); return startReceipt(text); },
    /** Receipt step 2: only objects from draft.confirm() are accepted. */
    saveConfirmedReceipt(confirmed, { category } = {}) {
      requireOpen();
      return this.add(expenseFromConfirmed(confirmed, { category }));
    },
  };
}
