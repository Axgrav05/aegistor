// SPDX-License-Identifier: UNLICENSED
// Application controller: vault lifecycle, auto-lock, expenses, receipts. All browser APIs are injected.
import { startOnboarding, unlockVault, availableMethods } from './vault.js';
import { createAutoLock } from './autolock.js';
import { createEncryptedStore, createFetchTransport, createLocalTransport, createTrustMemory } from './sync.js';
import { addExpense, editExpense, listExpenses, totalCents } from './expenses.js';
import { startReceipt, expenseFromConfirmed } from './receipt-flow.js';
import { DEFAULT_AUTO_LOCK_MS, parseWorkerOrigin } from './config.js';

export const RECORD_KEY = 'aegistor.vault';

export class AppError extends Error {
  /** @param {'LOCKED'|'ALREADY_SET_UP'|'NO_VAULT'} code */
  constructor(code, message) { super(message); this.name = 'AppError'; this.code = code; }
}

/**
 * @param {{storage: {getItem: Function, setItem: Function, removeItem: Function}, credentials?: object, fetchFn?: Function,
 *   workerOrigin?: string|null, rpId?: string, userId?: string, deviceId?: string, autoLockMs?: number,
 *   setTimer?: Function, clearTimer?: Function, random?: Function, now?: () => number, onLocked?: (info: object) => void,
 *   lock?: Function, sleep?: Function}} deps
 */
export function createApp(deps) {
  const { storage, credentials, fetchFn, rpId = 'localhost', userId = 'owner', deviceId = 'web-1', autoLockMs = DEFAULT_AUTO_LOCK_MS,
    setTimer, clearTimer, random, now = Date.now, onLocked = () => {}, lock, sleep } = deps;
  const workerOrigin = deps.workerOrigin == null ? null : parseWorkerOrigin(deps.workerOrigin);
  if (deps.workerOrigin != null && workerOrigin === null) throw new RangeError('invalid worker origin');

  let record = null;
  let store = null;
  let token = null; // bearer token: memory only, cleared on lock
  const autolock = createAutoLock({
    timeoutMs: autoLockMs, setTimer, clearTimer,
    onLock: (reason) => { const info = closeStore(); token = null; onLocked({ reason, ...info }); },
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
      ? createFetchTransport({ baseUrl: workerOrigin, getToken: () => token, fetchFn })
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

    setToken(t) { token = typeof t === 'string' && t ? t : null; },

    /** Onboarding step 1: see vault.startOnboarding. Step 2 is `finish.confirm(typedKey)`. */
    async beginOnboarding({ passphrase, passkey = false, passkeyLabel = 'This device', userName = 'Aegistor owner' } = {}) {
      if (record) throw new AppError('ALREADY_SET_UP', 'a vault already exists');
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
          await store.load();
          return this.status;
        },
      };
    },

    /** Unlock with passkey and/or recovery key and/or passphrase. */
    async unlock({ usePasskey = false, recoveryKey, passphrase } = {}) {
      if (!record) throw new AppError('NO_VAULT', 'no vault');
      if (store) return 'unlocked';
      const { session, type } = await unlockVault({
        record, random, recoveryKey, passphrase,
        passkey: usePasskey && credentials ? { credentials, rpId } : undefined,
      });
      openStore(session);
      try { await store.load(); } catch (e) { closeStore(); autolock.stop(); throw e; }
      return type;
    },

    /** Manual lock. Clears the session, plaintext state and token. */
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
