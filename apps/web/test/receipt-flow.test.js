import { test } from 'node:test';
import assert from 'node:assert/strict';
import { startReceipt, expenseFromConfirmed, isConfirmedReceipt, ReceiptFlowError } from '../src/receipt-flow.js';
import { addExpense, emptyState } from '../src/expenses.js';

const GOOD = 'CORNER STORE\nSUBTOTAL 11.00\nTAX 1.34\nTOTAL $12.34\n';
const meta = { store: 'Corner Store', date: '2026-02-01', id: 'rcpt-1', fileRef: 'unattached:rcpt-1' };

test('parse proposes a total but status is needs_confirmation (no saveable object yet)', () => {
  const d = startReceipt(GOOD);
  assert.equal(d.status, 'needs_confirmation');
  assert.equal(d.proposal.totalCents, 1234);
  assert.equal(d.abstain, null);
  assert.equal(isConfirmedReceipt(d), false);
  assert.throws(() => expenseFromConfirmed(d), ReceiptFlowError);
  assert.throws(() => expenseFromConfirmed({ receipt: {}, source: 'parsed_confirmed' }), { code: 'NOT_CONFIRMED' });
});

test('confirm requires userConfirmed === true and an explicit integer total', () => {
  const d = startReceipt(GOOD);
  for (const bad of [{}, { userConfirmed: 'yes' }, { userConfirmed: 1 }, { userConfirmed: true }, { userConfirmed: true, confirmedTotalCents: NaN }, { userConfirmed: true, confirmedTotalCents: '1234' }, { userConfirmed: true, confirmedTotalCents: 12.5 }]) {
    assert.throws(() => d.confirm({ ...meta, ...bad }), { code: 'NOT_CONFIRMED' }, JSON.stringify(bad));
  }
  assert.throws(() => d.confirm(undefined), { code: 'NOT_CONFIRMED' });
});

test('proposal is never used as an implicit default', () => {
  const d = startReceipt(GOOD);
  assert.throws(() => d.confirm({ ...meta, userConfirmed: true }), { code: 'NOT_CONFIRMED' });
});

test('confirming the proposed total yields parsed_confirmed; correcting it yields parsed_corrected', () => {
  const c = startReceipt(GOOD).confirm({ ...meta, userConfirmed: true, confirmedTotalCents: 1234 });
  assert.equal(c.source, 'parsed_confirmed');
  assert.equal(isConfirmedReceipt(c), true);
  assert.equal(c.receipt.totalCents, 1234);
  const c2 = startReceipt(GOOD).confirm({ ...meta, userConfirmed: true, confirmedTotalCents: 1200 });
  assert.equal(c2.source, 'parsed_corrected');
  assert.equal(c2.receipt.totalCents, 1200);
});

test('abstain -> manual entry only; reason surfaced', () => {
  const d = startReceipt('thanks for visiting\nno numbers here');
  assert.equal(d.status, 'manual_entry');
  assert.equal(d.proposal, null);
  assert.equal(d.abstain.reason, 'no_total_line');
  const c = d.confirm({ ...meta, userConfirmed: true, confirmedTotalCents: 999 });
  assert.equal(c.source, 'manual');
});

test('ambiguous totals abstain with candidates shown, not guessed', () => {
  const d = startReceipt('TOTAL 10.00\nTOTAL 12.00\n');
  assert.equal(d.status, 'manual_entry');
  assert.equal(d.abstain.reason, 'ambiguous_totals');
  assert.ok(d.abstain.candidates.length >= 2);
});

test('refund receipts abstain', () => {
  assert.equal(startReceipt('REFUND\nTOTAL REFUND 12.00\n').status, 'manual_entry');
});

test('invalid receipt metadata is rejected at confirm and the draft stays usable', () => {
  const d = startReceipt(GOOD);
  assert.throws(() => d.confirm({ ...meta, store: '  ', userConfirmed: true, confirmedTotalCents: 1234 }), { code: 'INVALID' });
  assert.throws(() => d.confirm({ ...meta, date: '2026-13-01', userConfirmed: true, confirmedTotalCents: 1234 }), { code: 'INVALID' });
  assert.equal(d.confirm({ ...meta, userConfirmed: true, confirmedTotalCents: 1234 }).source, 'parsed_confirmed');
});

test('a draft can be confirmed only once', () => {
  const d = startReceipt(GOOD);
  d.confirm({ ...meta, userConfirmed: true, confirmedTotalCents: 1234 });
  assert.throws(() => d.confirm({ ...meta, userConfirmed: true, confirmedTotalCents: 1234 }), { code: 'ALREADY_CONFIRMED' });
});

test('confirmed receipt becomes an expense whose amount equals the confirmed total', () => {
  const c = startReceipt(GOOD).confirm({ ...meta, userConfirmed: true, confirmedTotalCents: 1234 });
  const { state, expense } = addExpense(emptyState(), expenseFromConfirmed(c, { category: 'shopping' }));
  assert.equal(expense.amountCents, 1234);
  assert.equal(expense.receipt.id, 'rcpt-1');
  assert.equal(state.expenses.length, 1);
});

test('confirmed object cannot be forged by copying', () => {
  const c = startReceipt(GOOD).confirm({ ...meta, userConfirmed: true, confirmedTotalCents: 1234 });
  assert.throws(() => expenseFromConfirmed({ ...c }), { code: 'NOT_CONFIRMED' });
  assert.throws(() => { c.source = 'x'; }, TypeError); // frozen; ES modules are strict
});
