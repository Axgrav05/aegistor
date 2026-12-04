import { test } from 'node:test';
import assert from 'node:assert/strict';
import { emptyState, addExpense, editExpense, listExpenses, mergeStates, encodeState, decodeState, totalCents, ExpenseError } from '../src/expenses.js';

const base = { date: '2026-01-15', description: 'Coffee', amountCents: 450, category: 'food' };
let n = 0;
const opts = (t = 1000) => ({ now: () => t, newId: () => `id${++n}` });

test('add validates and appends', () => {
  const { state, expense } = addExpense(emptyState(), base, opts());
  assert.equal(state.expenses.length, 1);
  assert.equal(expense.updatedAt, 1000);
  for (const bad of [{ date: '2026-02-30' }, { date: 'x' }, { description: '  ' }, { description: 'a\u202Eb' }, { amountCents: 1.5 }, { amountCents: 2 ** 60 }, { category: 'nope' }]) {
    assert.throws(() => addExpense(emptyState(), { ...base, ...bad }, opts()), ExpenseError, JSON.stringify(bad));
  }
  assert.throws(() => addExpense(state, { ...base, id: expense.id }, opts()), { code: 'DUPLICATE' });
});

test('edit updates fields, bumps updatedAt monotonically, rejects unknown fields/ids', () => {
  const { state, expense } = addExpense(emptyState(), base, opts(5000));
  const r = editExpense(state, expense.id, { amountCents: 500 }, { now: () => 10 }); // clock went backwards
  assert.equal(r.expense.amountCents, 500);
  assert.ok(r.expense.updatedAt > expense.updatedAt);
  assert.throws(() => editExpense(state, expense.id, { id: 'x' }), { code: 'INVALID' });
  assert.throws(() => editExpense(state, 'missing', {}), { code: 'NOT_FOUND' });
  assert.throws(() => editExpense(state, expense.id, { amountCents: 1.5 }), ExpenseError);
});

test('receipt-backed amount cannot be edited silently', () => {
  const receipt = { id: 'r1', store: 'S', date: '2026-01-15', totalCents: 450, fileRef: 'f' };
  const { state, expense } = addExpense(emptyState(), { ...base, receipt }, opts());
  assert.throws(() => editExpense(state, expense.id, { amountCents: 1 }), { code: 'INVALID' });
  assert.equal(editExpense(state, expense.id, { description: 'x' }).expense.description, 'x');
  assert.throws(() => addExpense(emptyState(), { ...base, receipt: { ...receipt, totalCents: 1 } }, opts()), { code: 'INVALID' });
});

test('list sorts newest first and filters; total sums', () => {
  let s = emptyState();
  s = addExpense(s, { ...base, date: '2026-01-01', amountCents: 100 }, opts()).state;
  s = addExpense(s, { ...base, date: '2026-03-01', amountCents: 200, category: 'other' }, opts()).state;
  assert.deepEqual(listExpenses(s).map((e) => e.date), ['2026-03-01', '2026-01-01']);
  assert.equal(listExpenses(s, { category: 'other' }).length, 1);
  assert.equal(totalCents(s), 300);
});

test('merge: union, newest wins, commutative', () => {
  const a = addExpense(emptyState(), { ...base, id: 'a' }, opts(1)).state;
  const b = addExpense(emptyState(), { ...base, id: 'b' }, opts(1)).state;
  const a2 = editExpense(a, 'a', { description: 'new' }, { now: () => 50 }).state;
  const m1 = mergeStates(a2, mergeStates(a, b));
  const m2 = mergeStates(mergeStates(b, a), a2);
  assert.equal(m1.expenses.length, 2);
  assert.equal(m1.expenses.find((e) => e.id === 'a').description, 'new');
  const key = (s) => JSON.stringify([...s.expenses].sort((x, y) => (x.id < y.id ? -1 : 1)));
  assert.equal(key(m1), key(m2));
  // same timestamp, different content: deterministic either way
  const c1 = { schema: 1, expenses: [{ ...a.expenses[0], description: 'X' }] };
  const c2 = { schema: 1, expenses: [{ ...a.expenses[0], description: 'Y' }] };
  assert.equal(key(mergeStates(c1, c2)), key(mergeStates(c2, c1)));
});

test('encode/decode round trip and strict decode rejection', () => {
  const { state } = addExpense(emptyState(), base, opts());
  assert.deepEqual(decodeState(encodeState(state)), state);
  const enc = (o) => new TextEncoder().encode(JSON.stringify(o));
  assert.throws(() => decodeState(new Uint8Array([0xff, 0xfe])), { code: 'BAD_STATE' });
  assert.throws(() => decodeState(enc({ schema: 3, expenses: [], agents: [] })), { code: 'BAD_STATE' });
  assert.deepEqual(decodeState(enc({ schema: 1, expenses: [] })), { schema: 2, expenses: [], agents: [], inbox: { keys: [], seen: [], totals: {} } }); // schema 1 upgrades
  assert.throws(() => decodeState(enc({ schema: 1, expenses: [], agents: [] })), { code: 'BAD_STATE' });
  assert.throws(() => decodeState(enc({ schema: 1, expenses: [{ id: 'a' }] })), { code: 'BAD_STATE' });
  const e = state.expenses[0];
  assert.throws(() => decodeState(enc({ schema: 1, expenses: [e, e] })), { code: 'BAD_STATE' });
});
