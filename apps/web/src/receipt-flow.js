// SPDX-License-Identifier: UNLICENSED
// Receipt -> expense. A parsed total is only ever a PROPOSAL. Saving requires the user to type/confirm an explicit
// total; there is no code path from parse result to a saveable object that skips confirmation.
import { analyzeTotal, assertReceipt } from '../../../packages/receipts/src/index.js';

export class ReceiptFlowError extends Error {
  /** @param {'NOT_CONFIRMED'|'INVALID'|'ALREADY_CONFIRMED'} code */
  constructor(code, message) { super(message); this.name = 'ReceiptFlowError'; this.code = code; }
}

const confirmedBrand = new WeakSet();

/** True only for objects produced by ReceiptDraft.confirm(). */
export const isConfirmedReceipt = (x) => typeof x === 'object' && x !== null && confirmedBrand.has(x);

export class ReceiptDraft {
  #analysis; #done = false;
  /** @param {string} text OCR/pasted receipt text */
  constructor(text) { this.#analysis = analyzeTotal(text); }

  /** 'needs_confirmation' when the parser proposes a total; 'manual_entry' when it abstained. */
  get status() { return this.#analysis.totalCents === null ? 'manual_entry' : 'needs_confirmation'; }
  /** Proposed total to DISPLAY next to an empty input. Never used as a default value on confirm. */
  get proposal() {
    const a = this.#analysis;
    return a.totalCents === null ? null : { totalCents: a.totalCents, confidence: a.confidence, evidenceLine: a.evidenceLine };
  }
  /** Why the parser abstained, plus any candidate amounts to show. */
  get abstain() {
    const a = this.#analysis;
    return a.totalCents === null ? { reason: a.reason, candidates: a.candidates ?? [] } : null;
  }

  /**
   * @param {{confirmedTotalCents: number, userConfirmed: true, store: string, date: string, fileRef: string,
   *   id: string, orderNo?: string, note?: string}} c
   * `userConfirmed` must be literally `true` and `confirmedTotalCents` must be supplied by the caller (from user input).
   * @returns {Readonly<{receipt: object, source: 'parsed_confirmed'|'parsed_corrected'|'manual'}>}
   */
  confirm(c) {
    if (this.#done) throw new ReceiptFlowError('ALREADY_CONFIRMED', 'draft already confirmed');
    if (!c || c.userConfirmed !== true) throw new ReceiptFlowError('NOT_CONFIRMED', 'explicit user confirmation required');
    if (!Number.isSafeInteger(c.confirmedTotalCents)) throw new ReceiptFlowError('NOT_CONFIRMED', 'confirmedTotalCents must be an integer entered by the user');
    let receipt;
    try {
      const { id, store, date, fileRef, orderNo, note } = c;
      receipt = assertReceipt({ id, store, date, totalCents: c.confirmedTotalCents, fileRef, ...(orderNo !== undefined && { orderNo }), ...(note !== undefined && { note }) });
    } catch (e) { throw new ReceiptFlowError('INVALID', e.message); }
    const p = this.#analysis.totalCents;
    const source = p === null ? 'manual' : p === receipt.totalCents ? 'parsed_confirmed' : 'parsed_corrected';
    this.#done = true;
    const out = Object.freeze({ receipt, source });
    confirmedBrand.add(out);
    return out;
  }
}

export const startReceipt = (text) => new ReceiptDraft(text);

/** Convert a confirmed receipt into addExpense() input. Rejects anything not produced by confirm(). */
export function expenseFromConfirmed(confirmed, { category = 'other' } = {}) {
  if (!isConfirmedReceipt(confirmed)) throw new ReceiptFlowError('NOT_CONFIRMED', 'receipt was not confirmed by the user');
  const r = confirmed.receipt;
  return { date: r.date, description: r.store, amountCents: r.totalCents, category, receipt: { ...r, source: confirmed.source } };
}
