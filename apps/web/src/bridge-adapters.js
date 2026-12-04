// SPDX-License-Identifier: Apache-2.0
// Adapters that let the MCP bridge (the mcp-bridge package) run against the REAL vault state and the REAL agent
// records, instead of test doubles. Pure logic: the caller supplies `getState()` (fresh on every call, so a
// revocation or expiry takes effect on the very next tool call) and `save(state)` (persist/sync).
// What the vault cannot represent is refused loudly, never silently dropped:
//  - `notes`: the vault has no notes field;
//  - categories outside the vault's fixed set;
//  - link_receipt: vault receipts are human-confirmed records tied to the amount (locked decision 6), so an agent
//    cannot attach an unvalidated reference;
//  - delete: the vault has no delete operation (and no agent template can grant it).
import { addExpense, editExpense, listExpenses, ExpenseError } from './expenses.js';
import { decideForAgent } from './agents.js';

/** Categories the vault accepts (mirrors expenses.js). '' means uncategorised. */
export const VAULT_CATEGORIES = Object.freeze(['', 'food', 'transport', 'housing', 'health', 'shopping', 'other']);

const params = (message) => Object.assign(new Error(message), { code: 'params' });

/**
 * Policy hook for createBridge: looks the agent up in the CURRENT vault state on every call.
 * @param {{getState: () => {agents?: object[]}, agentId: string, now?: () => number, trusted?: () => boolean}} o
 *   `trusted` should return false while the app has an unverified first sync pending (see app.firstSyncPending): every call is then denied.
 * @returns {{evaluate: (req: object, counters: {writesThisHour:number, writesTotal:number}) => object}}
 */
export function policyFromVault({ getState, agentId, now = Date.now, trusted = () => true }) {
  if (typeof getState !== 'function' || typeof agentId !== 'string') throw new TypeError('getState and agentId are required');
  return {
    evaluate: (req, counters) => (trusted()
      ? decideForAgent(getState(), agentId, req, counters, { now })
      : { decision: 'deny', reason: 'this copy of the vault is not verified yet', ruleId: 'state-unverified' }),
  };
}

const toBridge = (e) => ({ id: e.id, date: e.date, amount_cents: e.amountCents, category: e.category, merchant: e.description });

function checkCategory(c) {
  if (c !== undefined && !VAULT_CATEGORIES.includes(c)) throw params(`category must be one of: ${VAULT_CATEGORIES.filter(Boolean).join(', ')}`);
}

function mapVaultError(e) {
  if (e instanceof ExpenseError) {
    if (e.code === 'DUPLICATE') return Object.assign(new Error('expense id already exists'), { code: 'conflict' });
    if (e.code === 'NOT_FOUND') return Object.assign(new Error('not found'), { code: 'not_found' });
    if (e.code === 'INVALID') return params(e.message);
  }
  return e; // anything else (including save failures) is reported by the bridge as a generic failure
}

/**
 * Store hook for createBridge, backed by the vault state.
 * Writes are serialised so two concurrent tool calls cannot overwrite each other.
 * @param {{getState: () => object, save: (state: object) => Promise<unknown>, now?: () => number, newId?: () => string}} o
 */
export function storeFromVault({ getState, save, now = Date.now, newId = () => crypto.randomUUID() }) {
  if (typeof getState !== 'function' || typeof save !== 'function') throw new TypeError('getState and save are required');
  let chain = Promise.resolve();
  const serial = (fn) => { const run = chain.then(fn, fn); chain = run.catch(() => {}); return run; };

  return {
    async list(f = {}) {
      checkCategory(f.category);
      return listExpenses(getState(), { category: f.category })
        .filter((e) => (!f.from || e.date >= f.from) && (!f.to || e.date <= f.to))
        .map(toBridge);
    },
    async get(id) {
      const e = getState().expenses.find((x) => x.id === id);
      return e ? toBridge(e) : null;
    },
    add(e) {
      return serial(async () => {
        if (e.notes !== undefined) throw params('notes are not supported by the vault');
        checkCategory(e.category);
        try {
          const { state, expense } = addExpense(getState(), { id: e.id, date: e.date, description: e.merchant, amountCents: e.amount_cents, category: e.category }, { now, newId });
          await save(state);
          return toBridge(expense);
        } catch (err) { throw mapVaultError(err); }
      });
    },
    update(id, patch) {
      return serial(async () => {
        if (patch.receipt !== undefined) throw params('receipts cannot be attached by an agent; confirm them in the app');
        if (patch.notes !== undefined) throw params('notes are not supported by the vault');
        checkCategory(patch.category);
        const p = {};
        if (patch.date !== undefined) p.date = patch.date;
        if (patch.amount_cents !== undefined) p.amountCents = patch.amount_cents;
        if (patch.category !== undefined) p.category = patch.category;
        if (patch.merchant !== undefined) p.description = patch.merchant;
        try {
          const { state, expense } = editExpense(getState(), id, p, { now });
          await save(state);
          return toBridge(expense);
        } catch (err) { throw mapVaultError(err); }
      });
    },
    async delete() { throw params('delete is not supported by the vault'); },
  };
}

/**
 * Step-up hook for createBridge, backed by the app. It asks the app to confirm THIS request digest with a fresh passkey
 * gesture and have the SERVER verify and consume it (see app.confirmSensitive), then echoes the request back as the bridge
 * requires. Any failure (cancelled, refused, offline, mismatch, replay) answers `verified: false`, which the bridge denies.
 * @param {(a: {action: string, bind: string}) => Promise<unknown>} confirm usually `(a) => app.confirmSensitive(a)`
 */
export function stepupHookFromApp(confirm) {
  if (typeof confirm !== 'function') throw new TypeError('confirm is required');
  return async (req) => {
    try {
      await confirm({ action: req.action, bind: req.requestDigest });
      return { verified: true, action: req.action, nonce: req.nonce, requestDigest: req.requestDigest };
    } catch {
      return { verified: false };
    }
  };
}
