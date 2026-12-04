// SPDX-License-Identifier: Apache-2.0
// Owner-side sealed inbox (option E in docs/agent-bridge-design.md). A write-only agent talks only to the server: it drops an
// encrypted, signed proposal. When the vault is unlocked, this module opens the proposals, verifies the agent's signature
// against the CONNECTED agent record, applies that agent's policy (scope, filters, caps, expiry, revocation) and only then
// adds the expense. Nothing the agent or the server controls can add a row without passing the same policy as a live call.
import { generateInboxKeyPair, openProposal } from '../../../packages/inbox/src/index.js';
import { addExpense, ExpenseError } from './expenses.js';
import { decideForAgent, agentStatus } from './agents.js';
import { VAULT_CATEGORIES } from './bridge-adapters.js';
import { activeInboxKey, MAX_INBOX_KEYS, MAX_SEEN } from './inbox-state.js';

const HOUR_MS = 60 * 60 * 1000;
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
export const MAX_ITEMS_PER_RUN = 100;
const ALLOWED_ARGS = ['idempotency_key', 'id', 'date', 'amount_cents', 'category', 'merchant'];

/** Adds an inbox key if the vault has none yet. Returns a NEW state. */
export async function ensureInboxKey(state, { now = Date.now } = {}) {
  const inbox = state.inbox;
  if (inbox.keys.length > 0) return { state, created: false };
  const kp = await generateInboxKeyPair();
  const key = { fp: kp.fingerprint, publicJwk: kp.publicJwk, privateJwk: kp.privateJwk, createdAt: now() };
  return { state: { ...state, inbox: { ...inbox, keys: [key] } }, created: true };
}

/** What an agent needs in order to seal to this vault. PUBLIC data only. Null until a key exists. */
export function agentInboxInfo(state) {
  const k = activeInboxKey(state.inbox);
  return k ? { publicJwk: { ...k.publicJwk }, fingerprint: k.fp, keyCount: state.inbox.keys.length } : null;
}

const toArgs = (args) => {
  for (const k of Object.keys(args)) if (!ALLOWED_ARGS.includes(k)) return null; // includes `notes`: the vault has none
  const { id, date, amount_cents: amountCents, category, merchant } = args;
  if (typeof id !== 'string' || typeof merchant !== 'string' || typeof category !== 'string') return null;
  if (typeof date !== 'string' || !DATE_RE.test(date) || !Number.isSafeInteger(amountCents) || amountCents < 0) return null;
  if (!VAULT_CATEGORIES.includes(category)) return null;
  return { id, date, amountCents, category, merchant };
};

/**
 * Process the server's pending items against the CURRENT state. Never throws for hostile items.
 * @param {object} state vault state (with .agents and .inbox)
 * @param {{id:string, sealed:string}[]} items from GET /v1/inbox
 * @returns {Promise<{state:object, accepted:{itemId:string, expenseId:string, agentId:string}[], rejected:{itemId:string, reason:string}[], ack:string[]}>}
 *   `ack` is every item that is finished (accepted, or refused for good) and safe to remove from the server. Items that
 *   could not be judged yet (for example the vault has no key) are NOT acked.
 */
export async function ingestInbox(state, items, { now = Date.now } = {}) {
  const accepted = [];
  const rejected = [];
  const ack = [];
  let cur = state;
  const keys = cur.inbox.keys;
  if (keys.length === 0) return { state, accepted, rejected: [], ack: [] };
  const byKeyid = new Map((cur.agents ?? []).map((a) => [a.keyid, a]));

  for (const item of (Array.isArray(items) ? items : []).slice(0, MAX_ITEMS_PER_RUN)) {
    const itemId = typeof item?.id === 'string' ? item.id : '?';
    const done = (reason) => { rejected.push({ itemId, reason }); ack.push(itemId); };
    if (!item || typeof item.sealed !== 'string') { done('malformed'); continue; }

    let opened = null;
    let lastReason = 'wrong_recipient';
    for (const k of keys) {
      const r = await openProposal({
        privateJwk: k.privateJwk, sealed: item.sealed, now: now(),
        // Only ACTIVE agents resolve: a revoked or expired agent's proposals are refused here.
        resolveAgent: (keyid) => { const a = byKeyid.get(keyid); return a && agentStatus(a, now()) === 'active' ? { publicKey: a.publicKey } : null; },
      });
      if (r.ok) { opened = r; break; }
      if (r.reason !== 'wrong_recipient') lastReason = r.reason;
    }
    if (!opened) { done(lastReason); continue; }

    const agent = byKeyid.get(opened.keyid);
    if (cur.inbox.seen.some((s) => s.k === opened.keyid && s.id === opened.proposal.id)) { done('duplicate'); continue; }
    const a = toArgs(opened.proposal.args);
    if (!a || opened.proposal.id.length > 50) { done('invalid_expense'); continue; }

    const t = now();
    const writesThisHour = cur.inbox.seen.filter((s) => s.k === opened.keyid && s.at > t - HOUR_MS).length;
    const writesTotal = cur.inbox.totals[opened.keyid] ?? 0;
    const d = decideForAgent(cur, agent.agentId, { tool: 'add_expense', scope: 'write:append', category: a.category, date: a.date, amount: a.amountCents }, { writesThisHour, writesTotal }, { now });
    // "ask" cannot be answered by an offline agent; the inbox only ever carries calls the policy plainly allows.
    if (d.decision !== 'allow') { done(`policy:${d.ruleId ?? 'denied'}`); continue; }

    let next;
    try {
      next = addExpense(cur, { id: `in-${opened.keyid.slice(0, 6)}-${opened.proposal.id}`, date: a.date, description: a.merchant, amountCents: a.amountCents, category: a.category }, { now }).state;
    } catch (e) {
      done(e instanceof ExpenseError ? `vault:${e.code}` : 'vault:error');
      continue;
    }
    const seen = [{ k: opened.keyid, id: opened.proposal.id, at: t }, ...next.inbox.seen].slice(0, MAX_SEEN);
    cur = { ...next, inbox: { ...next.inbox, seen, totals: { ...next.inbox.totals, [opened.keyid]: writesTotal + 1 } } };
    accepted.push({ itemId, expenseId: next.expenses[next.expenses.length - 1].id, agentId: agent.agentId });
    ack.push(itemId);
  }
  return { state: cur, accepted, rejected, ack };
}

export { MAX_INBOX_KEYS };
