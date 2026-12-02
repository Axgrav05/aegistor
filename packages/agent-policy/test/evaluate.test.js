// SPDX-License-Identifier: Apache-2.0
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { evaluate, HARD_DENY_TOOLS, TOOL_SCOPE, SCOPES, KNOWN_TOOLS } from '../src/index.js';

const NOW = '2026-06-01T12:00:00Z';
const ST = { writesThisHour: 0, writesTotal: 0 };

const base = () => ({
  agentId: 'budget-helper',
  label: 'Claude desktop',
  scopes: ['read:summary', 'read:expenses', 'write:append', 'write:edit'],
  filters: { categories: ['Groceries', 'Gas'], from: '2026-01-01', to: '2026-12-31', maxAmount: 500 },
  limits: { writesPerHour: 20, writesTotal: 200 },
  expiresAt: '2027-01-01T00:00:00Z',
  requireApproval: ['write:edit', 'write:delete', 'export'],
  allowedTools: ['get_budget_status', 'list_expenses', 'add_expense', 'update_expense', 'export_all'],
});

const req = (overrides = {}) => ({
  tool: 'list_expenses',
  scope: 'read:expenses',
  category: 'Groceries',
  date: '2026-03-01',
  amount: 40,
  now: NOW,
  ...overrides,
});

const writeReq = (overrides = {}) => req({ tool: 'add_expense', scope: 'write:append', ...overrides });

function assertDeny(decision, ruleId) {
  assert.equal(decision.decision, 'deny', JSON.stringify(decision));
  assert.equal(decision.ruleId, ruleId);
}

test('allows a request that satisfies every rule', () => {
  assert.deepEqual(evaluate(base(), req(), ST), {
    decision: 'allow',
    reason: 'within policy',
    ruleId: 'allow',
  });
});

test('hard-deny tools are denied regardless of policy or input validity', () => {
  for (const tool of HARD_DENY_TOOLS) {
    assertDeny(evaluate(base(), req({ tool }), ST), 'hard-deny');
    assertDeny(evaluate(null, req({ tool }), undefined), 'hard-deny');
    assertDeny(evaluate({ ...base(), allowedTools: [tool] }, req({ tool, scope: 'export' })), 'hard-deny');
  }
});

test('an invalid policy fails closed', () => {
  assertDeny(evaluate({ ...base(), extra: true }, req(), ST), 'policy-invalid');
  assertDeny(evaluate(null, req(), ST), 'policy-invalid');
  assertDeny(evaluate({ ...base(), scopes: ['nope'] }, req(), ST), 'policy-invalid');
});

test('malformed requests are denied', () => {
  assertDeny(evaluate(base(), null, ST), 'request-invalid');
  assertDeny(evaluate(base(), [], ST), 'request-invalid');
  assertDeny(evaluate(base(), req({ debug: true }), ST), 'request-invalid');
  assertDeny(evaluate(base(), req({ tool: '' }), ST), 'request-invalid');
  assertDeny(evaluate(base(), req({ scope: undefined }), ST), 'request-invalid');
  assertDeny(evaluate(base(), req({ scope: 'admin' }), ST), 'request-invalid');
  assertDeny(evaluate(base(), req({ now: 'yesterday' }), ST), 'request-invalid');
  assertDeny(evaluate(base(), req({ now: new Date('bad') }), ST), 'request-invalid');
});

test('expiry boundary: expired exactly at expiresAt, valid 1 ms before', () => {
  const policy = { ...base(), expiresAt: '2026-06-01T12:00:00.000Z' };
  assert.equal(evaluate(policy, req({ now: '2026-06-01T11:59:59.999Z' }), ST).decision, 'allow');
  assertDeny(evaluate(policy, req({ now: '2026-06-01T12:00:00.000Z' }), ST), 'expired');
  assertDeny(evaluate(policy, req({ now: '2026-06-01T12:00:01.000Z' }), ST), 'expired');
  assert.equal(evaluate(policy, req({ now: new Date('2026-06-01T11:59:59.999Z') }), ST).decision, 'allow');
});

test('tools outside allowedTools are denied', () => {
  assertDeny(evaluate(base(), req({ tool: 'delete_expense', scope: 'write:delete' }), ST), 'tool-not-allowed');
  assertDeny(evaluate(base(), req({ tool: 'link_receipt', scope: 'write:receipt' }), ST), 'tool-not-allowed');
});

test('scopes not granted are denied, even when the tool is allowed', () => {
  assertDeny(evaluate(base(), req({ tool: 'export_all', scope: 'export' }), ST), 'scope-not-granted');
  const noEdit = { ...base(), scopes: ['read:expenses'] };
  assertDeny(evaluate(noEdit, req({ tool: 'update_expense', scope: 'write:edit' }), ST), 'scope-not-granted');
});

test('category filter: missing or outside the list is denied', () => {
  assertDeny(evaluate(base(), req({ category: undefined }), ST), 'category-filter');
  assertDeny(evaluate(base(), req({ category: 'Rent' }), ST), 'category-filter');
  assert.equal(evaluate(base(), req({ category: 'Gas' }), ST).decision, 'allow');
});

test('date filter: boundaries are inclusive', () => {
  assert.equal(evaluate(base(), req({ date: '2026-01-01' }), ST).decision, 'allow');
  assert.equal(evaluate(base(), req({ date: '2026-12-31' }), ST).decision, 'allow');
  assertDeny(evaluate(base(), req({ date: '2025-12-31' }), ST), 'date-filter');
  assertDeny(evaluate(base(), req({ date: '2027-01-01' }), ST), 'date-filter');
});

test('date filter: missing or non-existent dates are denied', () => {
  assertDeny(evaluate(base(), req({ date: undefined }), ST), 'date-filter');
  assertDeny(evaluate(base(), req({ date: '2026-02-30' }), ST), 'date-filter');
  assertDeny(evaluate(base(), req({ date: '03/01/2026' }), ST), 'date-filter');
});

test('amount filter: equal to maxAmount is allowed, one cent over is denied', () => {
  assert.equal(evaluate(base(), req({ amount: 500 }), ST).decision, 'allow');
  assertDeny(evaluate(base(), req({ amount: 500.01 }), ST), 'amount-filter');
  assertDeny(evaluate(base(), req({ amount: undefined }), ST), 'amount-filter');
  assertDeny(evaluate(base(), req({ amount: -1 }), ST), 'amount-filter');
  assertDeny(evaluate(base(), req({ amount: NaN }), ST), 'amount-filter');
});

test('write limits: total and hourly caps', () => {
  assert.equal(evaluate(base(), writeReq({ category: 'Gas' }), { writesThisHour: 19, writesTotal: 199 }).decision, 'allow');
  assertDeny(evaluate(base(), writeReq({ category: 'Gas' }), { writesThisHour: 0, writesTotal: 200 }), 'writes-total-limit');
  assertDeny(evaluate(base(), writeReq({ category: 'Gas' }), { writesThisHour: 20, writesTotal: 1 }), 'writes-hour-limit');
});

test('write requests need valid counters; reads do not', () => {
  assertDeny(evaluate(base(), writeReq(), undefined), 'state-invalid');
  assertDeny(evaluate(base(), writeReq(), { writesThisHour: -1, writesTotal: 0 }), 'state-invalid');
  assertDeny(evaluate(base(), writeReq(), { writesThisHour: 0, writesTotal: '3' }), 'state-invalid');
  assert.equal(evaluate(base(), req(), undefined).decision, 'allow');
});

test('omitted limits mean no write cap', () => {
  const unlimited = { ...base(), limits: {} };
  assert.equal(evaluate(unlimited, writeReq(), { writesThisHour: 9999, writesTotal: 9999 }).decision, 'allow');
});

test('requireApproval returns ask only after all other checks pass', () => {
  const edit = evaluate(base(), req({ tool: 'update_expense', scope: 'write:edit' }), ST);
  assert.deepEqual(edit, {
    decision: 'ask',
    reason: 'write:edit requires human approval',
    ruleId: 'approval-required',
  });
  // Denials take precedence over approval.
  assertDeny(evaluate(base(), req({ tool: 'update_expense', scope: 'write:edit', amount: 600 }), ST), 'amount-filter');
  assertDeny(evaluate(base(), req({ tool: 'update_expense', scope: 'write:edit' }), { writesThisHour: 0, writesTotal: 200 }), 'writes-total-limit');
});

test('a policy with no requireApproval never asks', () => {
  const noApproval = { ...base(), requireApproval: [] };
  const d = evaluate(noApproval, req({ tool: 'update_expense', scope: 'write:edit' }), ST);
  assert.equal(d.decision, 'allow');
});

test('TOOL_SCOPE: a tool can only be used with its own scope (regression: wrong scope reached another tool)', () => {
  assert.equal(TOOL_SCOPE.link_receipt, 'write:receipt');
  assert.ok(SCOPES.includes('write:receipt'));
  const all = { ...base(), scopes: [...SCOPES], allowedTools: [...KNOWN_TOOLS], requireApproval: [] };
  for (const [tool, scope] of Object.entries(TOOL_SCOPE)) {
    const ok = evaluate(all, req({ tool, scope }), ST);
    assert.equal(ok.decision, 'allow', `${tool}: ${JSON.stringify(ok)}`);
    for (const other of SCOPES.filter((x) => x !== scope)) {
      assertDeny(evaluate(all, req({ tool, scope: other }), ST), 'scope-mismatch');
    }
  }
  assertDeny(evaluate(all, req({ tool: 'nonexistent', scope: 'read:expenses' }), ST), 'scope-mismatch');
});
