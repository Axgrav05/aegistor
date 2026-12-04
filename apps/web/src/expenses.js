// SPDX-License-Identifier: Apache-2.0
// Pure expense state operations. The whole state is one JSON blob that gets encrypted as a unit.
// Amounts are integer cents. All functions return new state objects.
import { mergeAgents, decodeAgents } from './agents.js';
import { emptyInbox, mergeInbox, decodeInbox } from './inbox-state.js';

export const STATE_SCHEMA = 2; // 2 adds `agents`; schema 1 (no agents) is still read and upgraded
export const MAX_EXPENSES = 20000;
const MAX_CENTS = 10 ** 11;
const ID_RE = /^[A-Za-z0-9_-]{1,128}$/;
// eslint-disable-next-line no-control-regex
const CONTROL_RE = /[\u0000-\u001f\u007f-\u009f\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF]/;
const CATEGORIES = new Set(['', 'food', 'transport', 'housing', 'health', 'shopping', 'other']);

export class ExpenseError extends Error {
  /** @param {'INVALID'|'NOT_FOUND'|'DUPLICATE'|'LIMIT'|'BAD_STATE'} code */
  constructor(code, message) { super(message); this.name = 'ExpenseError'; this.code = code; }
}

export const emptyState = () => ({ schema: STATE_SCHEMA, expenses: [], agents: [], inbox: emptyInbox() });

function isCalendarDate(s) {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(s);
  if (!m) return false;
  const d = new Date(Date.UTC(+m[1], +m[2] - 1, +m[3]));
  return d.getUTCFullYear() === +m[1] && d.getUTCMonth() === +m[2] - 1 && d.getUTCDate() === +m[3];
}

function validateFields(f) {
  const bad = (m) => { throw new ExpenseError('INVALID', m); };
  if (typeof f.date !== 'string' || !isCalendarDate(f.date)) bad('date must be a real YYYY-MM-DD date');
  if (typeof f.description !== 'string' || !f.description.trim() || f.description.length > 200 || CONTROL_RE.test(f.description)) bad('description must be 1-200 printable chars');
  if (!Number.isSafeInteger(f.amountCents) || Math.abs(f.amountCents) > MAX_CENTS) bad('amountCents must be an integer number of cents');
  if (typeof f.category !== 'string' || !CATEGORIES.has(f.category)) bad('unknown category');
  if (f.receipt !== undefined) {
    const r = f.receipt;
    if (!r || typeof r !== 'object' || typeof r.id !== 'string' || !ID_RE.test(r.id) || r.totalCents !== f.amountCents) bad('receipt must be a validated record matching the amount');
  }
}

/** @returns {{state: object, expense: object}} */
export function addExpense(state, { id, date, description, amountCents, category = '', receipt }, { now = Date.now, newId = () => crypto.randomUUID() } = {}) {
  const e = { id: id ?? newId(), date, description, amountCents, category, updatedAt: now() };
  if (receipt !== undefined) e.receipt = receipt;
  validateFields(e);
  if (!ID_RE.test(e.id)) throw new ExpenseError('INVALID', 'bad id');
  if (state.expenses.some((x) => x.id === e.id)) throw new ExpenseError('DUPLICATE', 'id exists');
  if (state.expenses.length >= MAX_EXPENSES) throw new ExpenseError('LIMIT', 'too many expenses');
  return { state: { ...state, expenses: [...state.expenses, e] }, expense: e };
}

/** Edit allowed fields only (date, description, amountCents, category). A receipt-backed amount cannot be edited here. */
export function editExpense(state, id, patch, { now = Date.now } = {}) {
  const cur = state.expenses.find((x) => x.id === id);
  if (!cur) throw new ExpenseError('NOT_FOUND', 'no such expense');
  const allowed = ['date', 'description', 'amountCents', 'category'];
  for (const k of Object.keys(patch)) if (!allowed.includes(k)) throw new ExpenseError('INVALID', 'cannot edit ' + k);
  if (cur.receipt && 'amountCents' in patch && patch.amountCents !== cur.amountCents) {
    throw new ExpenseError('INVALID', 'amount is tied to a confirmed receipt total; delete and re-add instead');
  }
  const next = { ...cur, ...patch, updatedAt: Math.max(now(), cur.updatedAt + 1) };
  validateFields(next);
  return { state: { ...state, expenses: state.expenses.map((x) => (x.id === id ? next : x)) }, expense: next };
}

/** Newest date first, then by id for stability. */
export function listExpenses(state, { category } = {}) {
  return state.expenses
    .filter((e) => category === undefined || e.category === category)
    .sort((a, b) => (a.date < b.date ? 1 : a.date > b.date ? -1 : a.id < b.id ? -1 : 1))
    .map((e) => ({ ...e }));
}

export const totalCents = (state) => state.expenses.reduce((s, e) => s + e.amountCents, 0);

/** Union by id; newer updatedAt wins, ties broken by canonical text so every device converges. Commutative. */
export function mergeStates(a, b) {
  const byId = new Map();
  for (const e of [...a.expenses, ...b.expenses]) {
    const c = byId.get(e.id);
    if (!c || e.updatedAt > c.updatedAt || (e.updatedAt === c.updatedAt && JSON.stringify(e) > JSON.stringify(c))) byId.set(e.id, e);
  }
  if (byId.size > MAX_EXPENSES) throw new ExpenseError('LIMIT', 'too many expenses');
  return { schema: STATE_SCHEMA, expenses: [...byId.values()], agents: mergeAgents(a.agents, b.agents), inbox: mergeInbox(a.inbox, b.inbox) };
}

export const encodeState = (state) => new TextEncoder().encode(JSON.stringify(state));

/** Strictly decode and validate decrypted bytes. */
export function decodeState(bytes) {
  let s;
  try { s = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)); } catch { throw new ExpenseError('BAD_STATE', 'state is not valid JSON'); }
  if (!s || (s.schema !== STATE_SCHEMA && s.schema !== 1) || !Array.isArray(s.expenses) || s.expenses.length > MAX_EXPENSES) throw new ExpenseError('BAD_STATE', 'unsupported state shape');
  if (s.schema === 1 && ('agents' in s || 'inbox' in s)) throw new ExpenseError('BAD_STATE', 'unsupported state shape');
  try { s.agents = decodeAgents(s.agents); } catch { throw new ExpenseError('BAD_STATE', 'bad agents'); }
  try { s.inbox = decodeInbox(s.inbox); } catch { throw new ExpenseError('BAD_STATE', 'bad inbox'); }
  s.schema = STATE_SCHEMA;
  const seen = new Set();
  for (const e of s.expenses) {
    if (!e || typeof e.id !== 'string' || !ID_RE.test(e.id) || seen.has(e.id) || !Number.isSafeInteger(e.updatedAt)) throw new ExpenseError('BAD_STATE', 'bad expense entry');
    seen.add(e.id);
    try { validateFields(e); } catch { throw new ExpenseError('BAD_STATE', 'bad expense entry'); }
  }
  return s;
}
