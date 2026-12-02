// SPDX-License-Identifier: Apache-2.0
// Test doubles with SYNTHETIC data only. Not for production use.

/**
 * @typedef {{id:string, date:string, amount_cents:number, category:string, merchant:string, notes?:string, receipt?:{ref:string, ocr_text?:string}}} Expense
 */

/** @type {Expense[]} */
export const SEED = [
  { id: 'e1', date: '2026-01-05', amount_cents: 4599, category: 'Groceries', merchant: 'Example Market', notes: 'weekly shop' },
  { id: 'e2', date: '2026-01-09', amount_cents: 3200, category: 'Gas', merchant: 'Sample Fuel' },
  { id: 'e3', date: '2026-01-15', amount_cents: 1250, category: 'Dining', merchant: 'Test Cafe', notes: 'lunch' },
  { id: 'e4', date: '2026-02-02', amount_cents: 8800, category: 'Groceries', merchant: 'Example Market' },
  { id: 'e5', date: '2026-02-11', amount_cents: 1999, category: 'Subscriptions', merchant: 'Demo Streaming' },
];

/**
 * In-memory store over expense objects with integer-cent amounts.
 * @param {Expense[]} [seed]
 */
export function createFakeStore(seed = SEED) {
  const rows = new Map(seed.map((e) => [e.id, structuredClone(e)]));
  const clone = (e) => structuredClone(e);
  return {
    /** @param {{category?:string, from?:string, to?:string}} [f] */
    async list(f = {}) {
      return [...rows.values()]
        .filter((e) => (!f.category || e.category === f.category) && (!f.from || e.date >= f.from) && (!f.to || e.date <= f.to))
        .sort((a, b) => (a.date + a.id).localeCompare(b.date + b.id)).map(clone);
    },
    async get(id) { return rows.has(id) ? clone(rows.get(id)) : null; },
    /** @param {Expense} e */
    async add(e) {
      if (rows.has(e.id)) throw Object.assign(new Error(`expense id already exists: ${e.id}`), { code: 'conflict' });
      rows.set(e.id, clone(e));
      return clone(e);
    },
    async update(id, patch) {
      const cur = rows.get(id);
      if (!cur) throw Object.assign(new Error(`not found: ${id}`), { code: 'not_found' });
      const next = { ...cur, ...patch, id };
      rows.set(id, next);
      return clone(next);
    },
    async delete(id) {
      if (!rows.delete(id)) throw Object.assign(new Error(`not found: ${id}`), { code: 'not_found' });
      return { id };
    },
  };
}

/**
 * Simple fake policy. Defaults mirror .docs/05: aggregates/list/add allowed,
 * link_receipt and update ask, delete and export denied.
 * @param {{decisions?: Record<string,'allow'|'deny'|'ask'>, allowedCategories?: string[], maxAmount?: number}} [cfg]
 */
export function createFakePolicy(cfg = {}) {
  const decisions = {
    get_budget_status: 'allow', list_expenses: 'allow', add_expense: 'allow',
    link_receipt: 'ask', update_expense: 'ask', delete_expense: 'deny', export_all: 'deny',
    ...cfg.decisions,
  };
  return {
    calls: /** @type {any[]} */ ([]),
    states: /** @type {any[]} */ ([]),
    evaluate(req, state) {
      this.calls.push(req);
      this.states.push(state);
      const d = decisions[req.tool] ?? 'deny';
      if (d === 'deny') return { decision: 'deny', reason: `tool ${req.tool} not permitted` };
      if (cfg.allowedCategories && req.category !== undefined && !cfg.allowedCategories.includes(req.category)) {
        return { decision: 'deny', reason: 'category not in scope' };
      }
      if (cfg.maxAmount !== undefined && req.amount !== undefined && req.amount > cfg.maxAmount) {
        return { decision: 'deny', reason: 'amount above limit' };
      }
      return { decision: d, reason: `fake policy: ${d}` };
    },
  };
}

/**
 * Fixed-window per-agent rate limiter implementing the rateLimit hook.
 * @param {{max:number, windowMs:number, now?:()=>number}} o
 */
export function createRateLimiter({ max, windowMs, now = Date.now }) {
  const hits = new Map();
  return {
    check({ agentId }) {
      const t = now();
      const arr = (hits.get(agentId) ?? []).filter((x) => t - x < windowMs);
      if (arr.length >= max) { hits.set(agentId, arr); return { allowed: false, reason: 'rate limit exceeded' }; }
      arr.push(t); hits.set(agentId, arr);
      return { allowed: true };
    },
  };
}
