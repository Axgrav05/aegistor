// SPDX-License-Identifier: Apache-2.0
// Application controller: vault lifecycle, auto-lock, expenses, receipts. All browser APIs are injected.
import { startOnboarding, unlockVault, availableMethods } from './vault.js';
import { createAutoLock } from './autolock.js';
import { createEncryptedStore, createFetchTransport, createLocalTransport, createTrustMemory } from './sync.js';
import { addExpense, editExpense, listExpenses, totalCents } from './expenses.js';
import { startReceipt, expenseFromConfirmed } from './receipt-flow.js';
import { DEFAULT_AUTO_LOCK_MS, parseWorkerOrigin } from './config.js';
import { redeemPairCode, createPairLink } from './pairing.js';
import { connectAgent, revokeAgent, listAgents, agentKeysSecret, AgentError } from './agents.js';
import { ensureInboxKey, agentInboxInfo, ingestInbox } from './inbox.js';
import { requestStepUp, consumeStepUp, createStepUpCredential, registerStepUpCredential, parseStoredIds, StepUpError, STEPUP_IDS_KEY, STEPUP_HEADER, STEPUP_ACTIONS } from './stepup.js';

export const RECORD_KEY = 'aegistor.vault';
export const FIRST_SYNC_KEY = 'aegistor.trust.unverified'; // persisted until the user accepts: a lock/unlock must not clear the warning
export const FIRST_SYNC_MESSAGE = 'This is the first time this device has seen your vault. A malicious or out-of-date server could be showing an old copy (for example one where a revoked agent is still active). Check that your latest changes from your other devices are here, then confirm.';

export { StepUpError, AgentError };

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
  let firstSyncPending = false; // true until the user accepts an unverified first sync (see FIRST_SYNC_KEY)
  let stepupIds = []; // enrolled step-up credential ids (public identifiers; persisted)
  const stepupCache = new Map(); // action -> {token, expires}: memory ONLY, cleared on lock/forget/any rejection
  let token = null; // bearer token: memory ONLY (never storage/URL). Survives lock; cleared by forget(), any 401, or page unload
  const lockListeners = new Set(); // called (before key material is dropped) every time the app locks
  const autolock = createAutoLock({
    timeoutMs: autoLockMs, setTimer, clearTimer,
    onLock: (reason) => {
      stepupCache.clear();
      for (const f of [...lockListeners]) { try { f(reason); } catch { /* a listener must never stop the lock */ } }
      const info = closeStore();
      onLocked({ reason, ...info });
    }, // key material goes; the API token stays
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
      stepupIds = parseStoredIds(await storage.getItem(STEPUP_IDS_KEY));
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

    /** True once a step-up passkey was enrolled from this device. */
    get stepUpEnabled() { return stepupIds.length > 0; },

    /**
     * Human step-up: a fresh passkey assertion (userVerification required) -> a 5 minute token for ONE action
     * ('delete' | 'export' | 'key_change' | 'agent_permission'). Memory only. Throws StepUpError.
     * @returns {Promise<{token: string, action: string, expires: number}>}
     */
    async stepUp(action, { fresh = false } = {}) {
      requireOpen();
      const hit = stepupCache.get(action);
      if (!fresh && hit && hit.expires - Math.floor(now() / 1000) > 30) return { token: hit.token, action, expires: hit.expires };
      stepupCache.delete(action);
      // Raw fetch: the worker answers EVERY failed verification with 401, which must not be mistaken for a dead bearer token.
      const r = await requestStepUp({ fetchFn, workerOrigin, token, credentials, rpId, action, credentialIds: stepupIds });
      stepupCache.set(action, r);
      return r;
    },

    /**
     * Confirms ONE specific request with a fresh passkey gesture and has the SERVER verify it. `bind` is the request digest
     * (64 hex, e.g. the MCP bridge's requestDigest). The token is minted for exactly that digest and action, never cached,
     * and consumed once; a token for another request, or a second use, is refused. Throws StepUpError.
     * @returns {Promise<{verified: true, action: string, bind: string}>}
     */
    async confirmSensitive({ action, bind }) {
      requireOpen();
      // Validate BEFORE any passkey prompt: a request that can never be consumed must not ask the human for a gesture.
      if (!STEPUP_ACTIONS.includes(action)) throw new StepUpError('BAD_ACTION');
      if (typeof bind !== 'string' || !/^[0-9a-f]{64}$/.test(bind)) throw new StepUpError('BAD_BIND');
      try {
        const r = await requestStepUp({ fetchFn, workerOrigin, token, credentials, rpId, action, bind, credentialIds: stepupIds });
        await consumeStepUp({ fetchFn, workerOrigin, token, stepupToken: r.token, action, bind });
      } catch (e) { if (e?.code === 'TOKEN_REJECTED') token = null; throw e; }
      return { verified: true, action, bind };
    },

    /**
     * "Enable step-up passkey": creates a dedicated ES256 passkey and registers its PUBLIC key with the worker (admin token).
     * The first credential needs no step-up; later ones do (pass {stepup} from this.stepUp('key_change')).
     */
    async enableStepUp({ stepupToken } = {}) {
      requireOpen();
      const c = await createStepUpCredential({ credentials, rpId });
      try { await registerStepUpCredential({ fetchFn, workerOrigin, token, ...c, stepupToken }); } catch (e) { if (e?.code === 'TOKEN_REJECTED') token = null; throw e; }
      stepupIds = [...new Set([...stepupIds, c.credentialId])];
      await storage.setItem(STEPUP_IDS_KEY, JSON.stringify(stepupIds));
      return { credentialId: c.credentialId };
    },

    /**
     * Sends a request to a step-up protected worker route: bearer + X-Stepup-Token for `action`. Returns the Response.
     * A 403 stepup_required drops the cached confirmation so the next call asks for the passkey again.
     */
    async sensitiveRequest(method, path, action, { body, headers = {} } = {}) {
      if (typeof path !== 'string' || !path.startsWith('/v1/') || path.includes('..')) throw new RangeError('invalid path');
      const su = await this.stepUp(action);
      const init = { method, cache: 'no-store', credentials: 'omit', referrerPolicy: 'no-referrer', headers: { ...headers, authorization: `Bearer ${token}`, [STEPUP_HEADER]: su.token } };
      if (body !== undefined) { init.body = typeof body === 'string' || body instanceof Uint8Array ? body : JSON.stringify(body); if (!init.headers['content-type']) init.headers['content-type'] = 'application/json'; }
      const res = await fetchFn(`${workerOrigin}${path}`, init);
      if (res.status === 401) { token = null; stepupCache.clear(); }
      if (res.status === 403) stepupCache.delete(action);
      return res;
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
          // Register the new passkey's PUBLIC key for step-up (best effort; "Enable step-up passkey" is the fallback).
          if (workerOrigin && token && ob.passkey?.stepupPublicKey) {
            try {
              await registerStepUpCredential({ fetchFn, workerOrigin, token, credentialId: ob.passkey.credentialId, publicKey: ob.passkey.stepupPublicKey });
              stepupIds = [...new Set([...stepupIds, ob.passkey.credentialId])];
              await storage.setItem(STEPUP_IDS_KEY, JSON.stringify(stepupIds));
            } catch { /* not admin, already enrolled or offline: the explicit action remains available */ }
          }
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
      if (store.unverifiedFirstSync) await storage.setItem(FIRST_SYNC_KEY, '1');
      firstSyncPending = (await storage.getItem(FIRST_SYNC_KEY)) === '1';
      return type;
    },

    /** "Sign out / forget this device": locks (key material cleared) AND drops the API token. */
    forget() { autolock.lock('forget'); token = null; stepupCache.clear(); },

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

    /** Runs `fn(reason)` whenever the app locks. Returns an unsubscribe function. The agent link uses this to hang up. */
    onLock(fn) { if (typeof fn !== 'function') throw new TypeError('fn required'); lockListeners.add(fn); return () => lockListeners.delete(fn); },

    /**
     * What the agent bridge needs to run against the open vault (see bridge-adapters.js). Calls through it deliberately do NOT
     * count as user activity, so an agent polling the vault cannot keep the app unlocked: the idle timer still runs out.
     * Every access re-checks that the vault is open, so a lock takes effect on the very next call.
     */
    bridgeContext() {
      requireOpen(); // refuses when locked; counts as activity once, at connect time
      const open = () => { if (!store || !store.isOpen) throw new AppError('LOCKED', 'app is locked'); return store; };
      return {
        getState: () => open().state,
        save: (state) => open().save(state),
        trusted: () => !firstSyncPending,
      };
    },

    /** True while an unverified first sync is awaiting the user's confirmation. Agent grants and the server key list are refused meanwhile. */
    get firstSyncPending() { return firstSyncPending; },
    /** The user confirmed they checked that this copy is current. Persisted. */
    async acceptFirstSync() { requireOpen(); await storage.removeItem(FIRST_SYNC_KEY); firstSyncPending = false; },

    /** Connected agents with status (active | expired | revoked). Public keys and policies only; no secrets live here. */
    agents() { return listAgents(requireOpen().state, { now }); },

    /**
     * Connect an agent (locked decision 2). Granting access is a permission change, so it needs a FRESH passkey
     * confirmation for 'agent_permission' first; without an enrolled step-up passkey it is refused (fail closed).
     * Nothing is stored unless the confirmation succeeds AND the input validates.
     * @param {{label:string, publicKey:any, template:string, expiresAt:string, signatureAgent?:string, scopes?:string[], filters?:object, limits?:object}} input
     */
    async connectAgent(input) {
      const s = requireOpen();
      if (firstSyncPending) throw new AppError('FIRST_SYNC_UNVERIFIED', FIRST_SYNC_MESSAGE);
      await this.stepUp('agent_permission', { fresh: true });
      const { state, agent } = await connectAgent(s.state, input, { now });
      return { agent, sync: await s.save(state) };
    },

    /** Revoke is immediate and permanent. It only tightens access, so it needs no step-up. */
    async revokeAgent(agentId) {
      const s = requireOpen();
      const { state, agent } = revokeAgent(s.state, agentId, { now });
      return { agent, sync: await s.save(state) };
    },

    /**
     * The AGENT_KEYS secret for the server (active agents that declared an https origin). Revoking an agent here is
     * immediate for the local bridge; the server keeps trusting a key until this secret is set again and redeployed.
     */
    agentKeys() { const s = requireOpen(); if (firstSyncPending) throw new AppError('FIRST_SYNC_UNVERIFIED', FIRST_SYNC_MESSAGE); return agentKeysSecret(s.state, { now }); },

    /**
     * Sealed inbox for write-only agents (design option E). Creates the vault's inbox key on first use and returns what an
     * agent needs to seal to this vault (PUBLIC key and its fingerprint; hand both to the agent out of band, never fetch the
     * key from the server). Gated by the first-sync check because the key becomes part of the vault.
     */
    async enableAgentInbox() {
      const s = requireOpen();
      if (firstSyncPending) throw new AppError('FIRST_SYNC_UNVERIFIED', FIRST_SYNC_MESSAGE);
      const { state, created } = await ensureInboxKey(s.state, { now });
      if (created) await s.save(state);
      return agentInboxInfo(created ? state : s.state);
    },

    /**
     * Pull pending proposals from the server, open and verify them locally, apply each agent's policy, add what is allowed,
     * save, and only THEN remove finished items from the server (replays are also blocked inside the vault).
     * @returns {Promise<{accepted: number, rejected: {itemId:string, reason:string}[], pending: number}>}
     */
    async processInbox() {
      const s = requireOpen();
      if (firstSyncPending) throw new AppError('FIRST_SYNC_UNVERIFIED', FIRST_SYNC_MESSAGE);
      if (!token) throw new AppError('NOT_SIGNED_IN', 'sign in first');
      const init = (method) => ({ method, cache: 'no-store', credentials: 'omit', referrerPolicy: 'no-referrer', headers: { authorization: `Bearer ${token}` } });
      const res = await fetchFn(`${workerOrigin}/v1/inbox`, init('GET'));
      if (res.status === 401) token = null;
      if (!res.ok) throw new AppError('INBOX_FETCH_FAILED', 'could not read the inbox');
      let items;
      try { items = (await res.json()).items; } catch { items = null; }
      if (!Array.isArray(items)) throw new AppError('INBOX_FETCH_FAILED', 'unexpected inbox response');
      const out = await ingestInbox(s.state, items, { now });
      // Remove items from the server ONLY once the vault change is acknowledged by the server. An offline or failed save keeps
      // them queued; the vault's own replay memory turns the next run into a harmless no-op for anything already applied.
      let durable = true;
      if (out.state !== s.state) { const r = await s.save(out.state); durable = !!r && r.status === 'synced'; }
      for (const id of durable ? out.ack : []) {
        if (!/^[0-9a-f]{16}-\d{13}-[0-9a-f]{8}$/.test(id)) continue;
        try { await fetchFn(`${workerOrigin}/v1/inbox/${id}`, init('DELETE')); } catch { /* best effort; the vault already remembers the proposal */ }
      }
      return { accepted: out.accepted.length, rejected: out.rejected, pending: durable ? items.length - out.ack.length : items.length };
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
