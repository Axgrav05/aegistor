// SPDX-License-Identifier: Apache-2.0
// End-to-end: the bridge wired to the REAL @aegistor/agent-policy.
import test from 'node:test';
import assert from 'node:assert/strict';
import { evaluate, appendOnly, readOnly, buildPolicy, TOOL_SCOPE } from '../../agent-policy/src/index.js';
import { createFakeStore } from '../src/index.js';
import { direct, body, addArgs } from './harness.js';

const NOW = Date.parse('2026-06-01T12:00:00Z');
const who = { agentId: 'agent-1', label: 'E2E', expiresAt: '2027-01-01T00:00:00Z' };
const wire = (policy, over = {}) => direct({
  now: () => NOW,
  policy: { evaluate: (req, state) => evaluate(policy, req, state) },
  ...over,
});
const text = (r) => r.result.content[0].text;

test('e2e allow: reads and append work against the real policy', async () => {
  const h = wire(appendOnly(who).policy); await h.init();
  const l = await h.call('list_expenses', {});
  assert.equal(l.result.isError, false);
  assert.equal(body(l).items.length, 5);
  const s = await h.call('get_budget_status', {});
  assert.equal(s.result.isError, false);
  const a = await h.call('add_expense', addArgs());
  assert.equal(a.result.isError, false, text(a));
  assert.ok(await h.store.get('n1'));
});

test('e2e deny: tool not granted, and read-only cannot write', async () => {
  const h = wire(appendOnly(who).policy); await h.init();
  const d = await h.call('delete_expense', { idempotency_key: 'key-00000002', id: 'e1' });
  assert.equal(d.result.isError, true);
  assert.match(text(d), /not allowed/);
  assert.ok(await h.store.get('e1'));
  const ro = wire(readOnly(who).policy); await ro.init();
  assert.equal((await ro.call('add_expense', addArgs())).result.isError, true);
  assert.equal(await ro.store.get('n1'), null);
});

test('e2e ask: link_receipt (write:receipt) requires approval and then executes', async () => {
  const seen = [];
  const h = wire(appendOnly(who).policy, { approve: async (r) => { seen.push(r); return true; } }); await h.init();
  const r = await h.call('link_receipt', { idempotency_key: 'key-00000001', id: 'e2', receipt_ref: 'r1' });
  assert.equal(r.result.isError, false, text(r));
  assert.equal(seen.length, 1);
  assert.equal((await h.store.get('e2')).receipt.ref, 'r1');
  const none = wire(appendOnly(who).policy); await none.init();
  const n = await none.call('link_receipt', { idempotency_key: 'key-00000001', id: 'e2', receipt_ref: 'r1' });
  assert.match(text(n), /no approval channel/);
});

test('e2e hard-deny: hard-deny tools are refused by the policy and not exposed by the bridge', async () => {
  const pol = appendOnly(who).policy;
  assert.equal(evaluate(pol, { tool: 'manage_keys', scope: 'read:summary', now: NOW }).ruleId, 'hard-deny');
  const h = wire(pol); await h.init();
  assert.equal((await h.call('manage_keys', {})).error.code, -32602);
  assert.equal((await h.call('change_policy', {})).error.code, -32602);
});

test('e2e scope mismatch: a caller that passes the wrong scope cannot reach another tool', async () => {
  const all = buildPolicy({
    ...who, scopes: ['read:summary', 'read:expenses', 'export', 'write:delete'],
    allowedTools: ['get_budget_status', 'list_expenses', 'export_all', 'delete_expense'], requireApproval: [],
  }).policy;
  // a buggy/malicious host adapter that rewrites the scope to a granted, read-only one
  const h = direct({ now: () => NOW, policy: { evaluate: (req, st) => evaluate(all, { ...req, scope: 'read:summary' }, st) } }); await h.init();
  const d = await h.call('delete_expense', { idempotency_key: 'key-00000001', id: 'e1' });
  assert.equal(d.result.isError, true);
  assert.ok(await h.store.get('e1'));
  assert.equal((await h.call('export_all', {})).result.isError, true);
  assert.equal((await h.call('list_expenses', {})).result.isError, true); // list_expenses with read:summary also mismatches
  assert.equal(TOOL_SCOPE.delete_expense, 'write:delete');
});

test('e2e: write caps from the template are enforced using bridge-owned counters', async () => {
  const pol = appendOnly({ ...who, limits: { writesTotal: 2 } }).policy;
  const h = wire(pol); await h.init();
  assert.equal((await h.call('add_expense', addArgs({ idempotency_key: 'key-00000001', id: 'n1' }))).result.isError, false);
  assert.equal((await h.call('add_expense', addArgs({ idempotency_key: 'key-00000002', id: 'n2' }))).result.isError, false);
  const third = await h.call('add_expense', addArgs({ idempotency_key: 'key-00000003', id: 'n3' }));
  assert.equal(third.result.isError, true);
  assert.match(text(third), /total write limit/);
  assert.equal(await h.store.get('n3'), null);
});

test('e2e: filters apply per row for reads and to old+new row for updates', async () => {
  const pol = buildPolicy({
    ...who, scopes: ['read:expenses', 'write:edit'], allowedTools: ['list_expenses', 'update_expense'],
    filters: { categories: ['Groceries', 'Gas'], maxAmount: 5000 }, requireApproval: [],
  }).policy;
  const h = wire(pol); await h.init();
  const l = await h.call('list_expenses', {});
  assert.equal(l.result.isError, false, text(l));
  assert.deepEqual(body(l).items.map((i) => i.id), ['e1', 'e2']); // e3 Dining, e4 over cap, e5 Subscriptions withheld
  assert.equal(body(l).some_withheld, true);
  const up = await h.call('update_expense', { idempotency_key: 'key-00000001', id: 'e1', patch: { amount_cents: 1000000000 } });
  assert.equal(up.result.isError, true);
  assert.match(text(up), /amount/);
  const mv = await h.call('update_expense', { idempotency_key: 'key-00000002', id: 'e2', patch: { category: 'Dining' } });
  assert.equal(mv.result.isError, true);
  assert.equal((await h.store.get('e1')).amount_cents, 4599);
  assert.equal((await h.store.get('e2')).category, 'Gas');
  const ok = await h.call('update_expense', { idempotency_key: 'key-00000003', id: 'e2', patch: { amount_cents: 100 } });
  assert.equal(ok.result.isError, false, text(ok));
});

test('e2e: policy expiry after approval wait denies the write', async () => {
  let t = NOW;
  const pol = appendOnly({ ...who, expiresAt: '2026-06-01T12:00:10Z' }).policy;
  const h = direct({
    now: () => t, policy: { evaluate: (req, st) => evaluate(pol, req, st) },
    approve: async () => { t = NOW + 60000; return true; },
  });
  await h.init();
  const r = await h.call('link_receipt', { idempotency_key: 'key-00000001', id: 'e2', receipt_ref: 'r1' });
  assert.equal(r.result.isError, true);
  assert.equal((await h.store.get('e2')).receipt, undefined);
});
