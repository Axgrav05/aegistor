// SPDX-License-Identifier: Apache-2.0
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { validatePolicy, HARD_DENY_TOOLS } from '../src/index.js';

const valid = () => ({
  agentId: 'budget-helper',
  label: 'Claude desktop',
  scopes: ['read:summary', 'read:expenses', 'write:append'],
  filters: { categories: ['Groceries', 'Gas'], from: '2026-01-01', to: '2026-12-31', maxAmount: 500 },
  limits: { writesPerHour: 20, writesTotal: 200 },
  expiresAt: '2027-01-01T00:00:00Z',
  requireApproval: ['write:edit', 'write:delete', 'export'],
  allowedTools: ['get_budget_status', 'list_expenses', 'add_expense'],
});

/** Returns the validation errors for a valid policy mutated by `mutate`. */
function errorsAfter(mutate) {
  const policy = valid();
  mutate(policy);
  const result = validatePolicy(policy);
  assert.equal(result.ok, false, 'expected rejection');
  return result.errors.join('\n');
}

test('accepts a well-formed policy', () => {
  assert.deepEqual(validatePolicy(valid()), { ok: true, errors: [] });
});

test('rejects non-object inputs', () => {
  for (const input of [null, undefined, [], 'policy', 42, true]) {
    assert.equal(validatePolicy(input).ok, false, String(input));
  }
});

test('rejects unknown top-level keys', () => {
  assert.match(errorsAfter((p) => { p.extra = 1; }), /unknown policy key: extra/);
  assert.match(errorsAfter((p) => { p.maxRows = undefined; }), /unknown policy key: maxRows/);
});

test('rejects unknown filter and limit keys', () => {
  assert.match(errorsAfter((p) => { p.filters.minAmount = 1; }), /unknown filters key: minAmount/);
  assert.match(errorsAfter((p) => { p.limits.writesPerDay = 5; }), /unknown limits key: writesPerDay/);
});

test('requires the core fields', () => {
  for (const key of ['agentId', 'label', 'scopes', 'expiresAt', 'allowedTools']) {
    assert.match(errorsAfter((p) => { delete p[key]; }), new RegExp(`${key} is required`));
  }
});

test('rejects malformed expiresAt values', () => {
  for (const value of ['2027-01-01', 'tomorrow', '', 1767225600000, '2026-02-30T00:00:00Z']) {
    assert.match(errorsAfter((p) => { p.expiresAt = value; }), /expiresAt/, String(value));
  }
});

test('rejects bad filter dates and inverted ranges', () => {
  assert.match(errorsAfter((p) => { p.filters.from = '2026-13-01'; }), /filters\.from/);
  assert.match(errorsAfter((p) => { p.filters.to = '2026-02-30'; }), /filters\.to/);
  assert.match(errorsAfter((p) => { p.filters.from = '2026-06-01'; p.filters.to = '2026-05-01'; }), /not be after/);
});

test('rejects negative or non-integer limits', () => {
  assert.match(errorsAfter((p) => { p.limits.writesPerHour = -1; }), /writesPerHour/);
  assert.match(errorsAfter((p) => { p.limits.writesTotal = 1.5; }), /writesTotal/);
  assert.match(errorsAfter((p) => { p.limits.writesTotal = '5'; }), /writesTotal/);
});

test('rejects duplicate and unknown scopes', () => {
  assert.match(errorsAfter((p) => { p.scopes = ['read:summary', 'read:summary']; }), /duplicate scopes/);
  assert.match(errorsAfter((p) => { p.scopes = ['read:all']; }), /unknown scopes entry: read:all/);
  assert.match(errorsAfter((p) => { p.scopes = ['delete']; }), /unknown scopes entry: delete/);
});

test('rejects unknown requireApproval entries', () => {
  assert.match(errorsAfter((p) => { p.requireApproval = ['write:nuke']; }), /unknown requireApproval entry/);
});

test('rejects unknown and hard-deny tools in allowedTools', () => {
  assert.match(errorsAfter((p) => { p.allowedTools = ['made_up_tool']; }), /unknown allowedTools entry/);
  for (const tool of HARD_DENY_TOOLS) {
    assert.equal(errorsAfter((p) => { p.allowedTools = [tool]; }).length > 0, true, tool);
  }
});

test('rejects bad amounts and empty categories', () => {
  assert.match(errorsAfter((p) => { p.filters.maxAmount = -1; }), /maxAmount/);
  assert.match(errorsAfter((p) => { p.filters.maxAmount = NaN; }), /maxAmount/);
  assert.match(errorsAfter((p) => { p.filters.maxAmount = '500'; }), /maxAmount/);
  assert.match(errorsAfter((p) => { p.filters.categories = []; }), /must not be empty/);
});

test('rejects bad agentId and label', () => {
  assert.match(errorsAfter((p) => { p.agentId = 'bad id!'; }), /agentId/);
  assert.match(errorsAfter((p) => { p.agentId = ''; }), /agentId/);
  assert.match(errorsAfter((p) => { p.label = '   '; }), /label/);
  assert.match(errorsAfter((p) => { p.label = 'x'.repeat(121); }), /label/);
});

test('rejects non-object filters and limits', () => {
  assert.match(errorsAfter((p) => { p.filters = []; }), /filters must be an object/);
  assert.match(errorsAfter((p) => { p.limits = 'none'; }), /limits must be an object/);
});

test('hard-deny tool list is fixed', () => {
  assert.deepEqual(
    [...HARD_DENY_TOOLS],
    ['manage_keys', 'enroll_device', 'change_policy', 'restore_history', 'disable_audit'],
  );
});
