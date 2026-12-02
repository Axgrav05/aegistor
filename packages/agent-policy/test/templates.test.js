// SPDX-License-Identifier: Apache-2.0
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  readOnly,
  appendOnly,
  buildPolicy,
  validatePolicy,
  evaluate,
  DEFAULT_REQUIRE_APPROVAL,
} from '../src/index.js';

const NOW = '2026-06-01T12:00:00Z';
const EXPIRY = '2027-01-01T00:00:00Z';
const who = { agentId: 'helper', label: 'Helper', expiresAt: EXPIRY };
const ST = { writesThisHour: 0, writesTotal: 0 };

test('readOnly validates and grants only read scopes', () => {
  const r = readOnly(who);
  assert.equal(r.ok, true);
  assert.deepEqual(r.errors, []);
  assert.deepEqual(r.policy.scopes, ['read:summary', 'read:expenses']);
  assert.deepEqual(r.policy.allowedTools, ['get_budget_status', 'list_expenses']);
  assert.deepEqual(r.policy.requireApproval, []);
  assert.equal(validatePolicy(r.policy).ok, true);
});

test('appendOnly validates, grants append only, and applies default limits', () => {
  const r = appendOnly(who);
  assert.equal(r.ok, true);
  assert.deepEqual(r.policy.scopes, ['read:summary', 'read:expenses', 'write:append', 'write:receipt']);
  assert.ok(r.policy.allowedTools.includes('add_expense'));
  assert.deepEqual(r.policy.limits, { writesPerHour: 20, writesTotal: 200 });
  assert.deepEqual(r.policy.requireApproval, ['write:edit', 'write:receipt']);
  assert.equal(validatePolicy(r.policy).ok, true);
});

test('templates keep delete and export off', () => {
  for (const r of [readOnly(who), appendOnly(who)]) {
    assert.equal(r.policy.scopes.includes('write:delete'), false);
    assert.equal(r.policy.scopes.includes('export'), false);
    assert.equal(r.policy.allowedTools.includes('delete_expense'), false);
    assert.equal(r.policy.allowedTools.includes('export_all'), false);
  }
});

test('buildPolicy defaults: nothing granted, delete and export off, update needs approval', () => {
  const r = buildPolicy(who);
  assert.equal(r.ok, true);
  assert.deepEqual(r.policy.scopes, []);
  assert.deepEqual(r.policy.allowedTools, []);
  assert.deepEqual(r.policy.requireApproval, [...DEFAULT_REQUIRE_APPROVAL]);
  assert.ok(r.policy.requireApproval.includes('write:edit'));
});

test('buildPolicy keeps the approval default when the option is undefined', () => {
  const r = buildPolicy({ ...who, requireApproval: undefined });
  assert.deepEqual(r.policy.requireApproval, ['write:edit', 'write:receipt']);
});

test('buildPolicy allows an explicit empty requireApproval', () => {
  const r = buildPolicy({ ...who, requireApproval: [] });
  assert.equal(r.ok, true);
  assert.deepEqual(r.policy.requireApproval, []);
});

test('templates and builder reject unknown or overriding options', () => {
  const r1 = readOnly({ ...who, scopes: ['export'] });
  assert.equal(r1.ok, false);
  assert.equal(r1.policy, null);
  assert.match(r1.errors.join(' '), /unknown option: scopes/);
  assert.equal(appendOnly({ ...who, allowedTools: ['delete_expense'] }).ok, false);
  assert.equal(buildPolicy({ ...who, bogus: 1 }).ok, false);
});

test('templates require expiresAt and a valid agentId', () => {
  const missing = readOnly({ agentId: 'helper', label: 'Helper' });
  assert.equal(missing.ok, false);
  assert.match(missing.errors.join(' '), /expiresAt is required/);
  assert.equal(readOnly({ ...who, agentId: 'bad id' }).ok, false);
});

test('readOnly template evaluates: reads allowed, writes denied', () => {
  const { policy } = readOnly(who);
  assert.equal(evaluate(policy, { tool: 'list_expenses', scope: 'read:expenses', now: NOW }, ST).decision, 'allow');
  const write = evaluate(policy, { tool: 'add_expense', scope: 'write:append', now: NOW }, ST);
  assert.equal(write.ruleId, 'tool-not-allowed');
});

test('appendOnly template evaluates: append allowed, delete and cap enforced', () => {
  const { policy } = appendOnly(who);
  assert.equal(evaluate(policy, { tool: 'add_expense', scope: 'write:append', now: NOW }, ST).decision, 'allow');
  assert.equal(
    evaluate(policy, { tool: 'delete_expense', scope: 'write:delete', now: NOW }, ST).ruleId,
    'tool-not-allowed',
  );
  assert.equal(
    evaluate(policy, { tool: 'add_expense', scope: 'write:append', now: NOW }, { writesThisHour: 0, writesTotal: 200 }).ruleId,
    'writes-total-limit',
  );
});

test('templates do not share mutable defaults between calls', () => {
  const first = appendOnly(who);
  first.policy.scopes.push('export');
  first.policy.limits.writesTotal = 999999;
  const second = appendOnly(who);
  assert.deepEqual(second.policy.scopes, ['read:summary', 'read:expenses', 'write:append', 'write:receipt']);
  assert.deepEqual(second.policy.limits, { writesPerHour: 20, writesTotal: 200 });
});

test('buildPolicy defaults to 20 writes/hour and 200 total; explicit limits override per key', () => {
  assert.deepEqual(buildPolicy(who).policy.limits, { writesPerHour: 20, writesTotal: 200 });
  assert.deepEqual(buildPolicy({ ...who, limits: { writesTotal: 5 } }).policy.limits, { writesPerHour: 20, writesTotal: 5 });
  assert.deepEqual(appendOnly({ ...who, limits: { writesPerHour: 1 } }).policy.limits, { writesPerHour: 1, writesTotal: 200 });
});

test('appendOnly grants link_receipt behind approval', () => {
  const { policy } = appendOnly(who);
  assert.ok(policy.allowedTools.includes('link_receipt'));
  const d = evaluate(policy, { tool: 'link_receipt', scope: 'write:receipt', now: NOW }, ST);
  assert.equal(d.decision, 'ask');
});
