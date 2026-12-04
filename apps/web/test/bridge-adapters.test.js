// The REAL MCP bridge over the REAL vault state and agent records (no test doubles for policy or store).
// Synthetic keys and data only.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createBridge } from '../../../packages/mcp-bridge/src/index.js';
import { policyFromVault, storeFromVault, VAULT_CATEGORIES } from '../src/bridge-adapters.js';
import { emptyState, addExpense } from '../src/expenses.js';
import { connectAgent, revokeAgent } from '../src/agents.js';

const T0 = Date.parse('2026-12-04T12:00:00Z');
const DAY = 86400000;

async function newKey() {
  const { publicKey } = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
  const j = await crypto.subtle.exportKey('jwk', publicKey);
  return { kty: j.kty, crv: j.crv, x: j.x };
}

/** A vault holder + a connected agent + a bridge wired with the adapters. */
async function rig({ template = 'log_expenses', agentOver = {}, bridgeOver = {}, saves = [], slowSave = false } = {}) {
  let clock = T0;
  const now = () => clock;
  let state = emptyState();
  for (const [id, date, desc, cents, cat] of [['e1', '2026-11-02', 'Corner Cafe', 1250, 'food'], ['e2', '2026-11-09', 'Metro card', 3000, 'transport'], ['e3', '2026-11-15', 'Rent', 120000, 'housing']]) {
    state = addExpense(state, { id, date, description: desc, amountCents: cents, category: cat }, { now }).state;
  }
  const c = await connectAgent(state, { label: 'Test agent', publicKey: await newKey(), template, expiresAt: new Date(T0 + 30 * DAY).toISOString(), ...agentOver }, { now });
  state = c.state;
  const holder = { get state() { return state; }, set state(s) { state = s; } };
  const getState = () => state;
  const save = async (s) => { if (slowSave) await new Promise((res) => setTimeout(res, 5)); saves.push(s); state = s; };
  const bridge = createBridge({
    agentId: c.agent.agentId,
    policy: policyFromVault({ getState, agentId: c.agent.agentId, now }),
    store: storeFromVault({ getState, save, now }),
    now,
    ...bridgeOver,
  });
  let id = 1;
  const rpc = (method, p) => bridge.handleMessage({ jsonrpc: '2.0', id: id++, method, params: p });
  await rpc('initialize', {});
  await bridge.handleMessage({ jsonrpc: '2.0', method: 'notifications/initialized' });
  const call = (name, args) => rpc('tools/call', { name, arguments: args });
  return { bridge, holder, call, agent: c.agent, advance: (ms) => { clock += ms; }, now, saves, getState };
}
const body = (r) => r.result?.structuredContent;
const txt = (r) => (r.result ? r.result.content[0].text : r.error.message);
const add = (o = {}) => ({ idempotency_key: 'key-00000001', id: 'n1', date: '2026-12-01', amount_cents: 500, category: 'food', merchant: 'Test Diner', ...o });

test('read_only agent reads real vault data mapped to the bridge shape; writes are denied', async () => {
  const r = await rig({ template: 'read_only' });
  const list = await r.call('list_expenses', {});
  assert.equal(list.result.isError, false);
  const items = body(list).items;
  assert.equal(items.length, 3);
  assert.ok(items.every((i) => 'amount_cents' in i && 'merchant' in i));
  const sum = await r.call('get_budget_status', {});
  assert.equal(sum.result.isError, false);
  const w = await r.call('add_expense', add());
  assert.equal(w.result.isError, true);
  assert.match(txt(w), /Denied by policy/);
  assert.equal(r.getState().expenses.length, 3);
});

test('log_expenses agent can append; the vault stores description/amountCents and saves', async () => {
  const saves = [];
  const r = await rig({ template: 'log_expenses', saves });
  const a = await r.call('add_expense', add());
  assert.equal(a.result.isError, false);
  const row = r.getState().expenses.find((e) => e.id === 'n1');
  assert.deepEqual([row.description, row.amountCents, row.category, row.date], ['Test Diner', 500, 'food', '2026-12-01']);
  assert.equal(saves.length, 1);
  const dup = await r.call('add_expense', add({ idempotency_key: 'key-00000002' }));
  assert.equal(dup.result.isError, true);
  assert.match(txt(dup), /already exists/);
  assert.equal(r.getState().expenses.length, 4);
});

test('what the vault cannot store is refused, not silently dropped: notes, unknown category, receipts', async () => {
  const r = await rig({ template: 'log_expenses' });
  const n = await r.call('add_expense', add({ notes: 'hello' }));
  assert.equal(n.error.code, -32602);
  assert.match(n.error.message, /notes are not supported/);
  const c = await r.call('add_expense', add({ idempotency_key: 'key-00000002', category: 'Dining' }));
  assert.equal(c.error.code, -32602);
  assert.match(c.error.message, /category must be one of/);
  assert.equal(r.getState().expenses.length, 3, 'nothing was stored');
  assert.deepEqual(VAULT_CATEGORIES.slice(0, 2), ['', 'food']);
});

test('link_receipt: no template grants it, and the vault adapter refuses it even if policy were bypassed', async () => {
  for (const template of ['read_only', 'log_expenses', 'everything_except_delete']) {
    const r = await rig({ template, bridgeOver: { approve: async () => true } });
    const l = await r.call('link_receipt', { idempotency_key: 'key-00000009', id: 'e1', receipt_ref: 'img-1', ocr_text: 'TOTAL 99.99' });
    assert.equal(l.result.isError, true, template);
    assert.match(txt(l), /Denied by policy/);
    assert.equal(r.getState().expenses.find((e) => e.id === 'e1').receipt, undefined);
  }
  const store = storeFromVault({ getState: () => emptyState(), save: async () => {} });
  await assert.rejects(store.update('e1', { receipt: { ref: 'x' } }), { code: 'params' });
});

test('edit: "ask" needs human approval, then maps merchant/amount; notes and receipts in a patch are refused', async () => {
  let asked = 0;
  const r = await rig({ template: 'everything_except_delete', bridgeOver: { approve: async () => { asked++; return true; } } });
  const u = await r.call('update_expense', { idempotency_key: 'key-0000000a', id: 'e1', patch: { merchant: 'Corner Cafe 2', amount_cents: 1300 } });
  assert.equal(u.result.isError, false);
  assert.equal(asked, 1);
  const row = r.getState().expenses.find((e) => e.id === 'e1');
  assert.deepEqual([row.description, row.amountCents], ['Corner Cafe 2', 1300]);
  const bad = await r.call('update_expense', { idempotency_key: 'key-0000000b', id: 'e1', patch: { notes: 'x' } });
  assert.equal(bad.error.code, -32602);
  const nf = await r.call('update_expense', { idempotency_key: 'key-0000000c', id: 'nope', patch: { merchant: 'x' } });
  assert.equal(nf.result.isError, true);
  const r2 = await rig({ template: 'everything_except_delete', bridgeOver: { approve: async () => false } });
  const denied = await r2.call('update_expense', { idempotency_key: 'key-0000000a', id: 'e1', patch: { merchant: 'Nope' } });
  assert.equal(denied.result.isError, true);
  assert.equal(r2.getState().expenses.find((e) => e.id === 'e1').description, 'Corner Cafe');
});

test('delete: refused under EVERY template by policy, and by the vault adapter even if policy were bypassed', async () => {
  for (const template of ['read_only', 'log_expenses', 'everything_except_delete']) {
    const r = await rig({ template, bridgeOver: { approve: async () => true, stepup: async (q) => ({ verified: true, action: q.action, nonce: q.nonce, requestDigest: q.requestDigest }) } });
    const d = await r.call('delete_expense', { idempotency_key: 'key-00000001', id: 'e1' });
    assert.equal(d.result.isError, true, template);
    assert.match(txt(d), /Denied by policy/);
    assert.equal(r.getState().expenses.length, 3);
  }
  const store = storeFromVault({ getState: () => emptyState(), save: async () => {} });
  await assert.rejects(store.delete('e1'), { code: 'params' });
});

test('export needs approval AND a human step-up; without the step-up hook it is refused', async () => {
  const withBoth = await rig({ template: 'everything_except_delete', bridgeOver: { approve: async () => true, stepup: async (q) => ({ verified: true, action: q.action, nonce: q.nonce, requestDigest: q.requestDigest }) } });
  const ok = await withBoth.call('export_all', {});
  assert.equal(ok.result.isError, false);
  assert.equal(body(ok).items.length, 3);
  const noStepup = await rig({ template: 'everything_except_delete', bridgeOver: { approve: async () => true } });
  const refused = await noStepup.call('export_all', {});
  assert.equal(refused.result.isError, true);
  assert.equal(body(refused).code, 'STEPUP_REQUIRED');
  const lessPowerful = await rig({ template: 'log_expenses', bridgeOver: { approve: async () => true, stepup: async (q) => ({ verified: true, action: q.action, nonce: q.nonce, requestDigest: q.requestDigest }) } });
  assert.match(txt(await lessPowerful.call('export_all', {})), /Denied by policy/);
});

test('revoking an agent takes effect on its very next call, mid-session', async () => {
  const r = await rig({ template: 'read_only' });
  assert.equal((await r.call('list_expenses', {})).result.isError, false);
  r.holder.state = revokeAgent(r.getState(), r.agent.agentId, { now: r.now }).state; // e.g. synced from another device
  const after = await r.call('list_expenses', {});
  assert.equal(after.result.isError, true);
  assert.match(txt(after), /agent was revoked/);
});

test('an agent that expires mid-session is cut off', async () => {
  const r = await rig({ template: 'read_only', agentOver: { expiresAt: new Date(T0 + 2 * 3600000).toISOString() } });
  assert.equal((await r.call('list_expenses', {})).result.isError, false);
  r.advance(3 * 3600000);
  assert.match(txt(await r.call('list_expenses', {})), /agent access expired/);
});

test('policy filters are enforced per row on real data (category filter)', async () => {
  const r = await rig({ template: 'read_only', agentOver: { filters: { categories: ['food'] } } });
  const list = await r.call('list_expenses', {});
  assert.equal(list.result.isError, false);
  assert.deepEqual(body(list).items.map((i) => i.id), ['e1']);
  assert.equal(body(list).some_withheld, true);
});

test('concurrent writes are serialised: both land, neither overwrites the other (slow save widens the race)', async () => {
  const r = await rig({ template: 'log_expenses', slowSave: true });
  const [a, b] = await Promise.all([
    r.call('add_expense', add({ idempotency_key: 'key-0000000a', id: 'p1' })),
    r.call('add_expense', add({ idempotency_key: 'key-0000000b', id: 'p2' })),
  ]);
  assert.equal(a.result.isError, false);
  assert.equal(b.result.isError, false);
  assert.deepEqual(r.getState().expenses.map((e) => e.id).sort(), ['e1', 'e2', 'e3', 'p1', 'p2']);
});

test('a failing save is a generic tool error and leaves the vault unchanged', async () => {
  let state = emptyState();
  const c = await connectAgent(state, { label: 'A', publicKey: await newKey(), template: 'log_expenses', expiresAt: new Date(Date.now() + 30 * DAY).toISOString() });
  state = c.state;
  const bridge = createBridge({
    agentId: c.agent.agentId,
    policy: policyFromVault({ getState: () => state, agentId: c.agent.agentId }),
    store: storeFromVault({ getState: () => state, save: async () => { throw new Error('disk full: secret detail'); } }),
  });
  await bridge.handleMessage({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} });
  await bridge.handleMessage({ jsonrpc: '2.0', method: 'notifications/initialized' });
  const r = await bridge.handleMessage({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'add_expense', arguments: add() } });
  assert.equal(r.result.isError, true);
  assert.ok(!r.result.content[0].text.includes('secret detail'), 'internal error text is not leaked to the agent');
  assert.equal(state.expenses.length, 0);
});

test('adapter constructors validate their inputs', () => {
  assert.throws(() => policyFromVault({ agentId: 'a' }), TypeError);
  assert.throws(() => policyFromVault({ getState: () => ({}) }), TypeError);
  assert.throws(() => storeFromVault({ getState: () => ({}) }), TypeError);
  assert.throws(() => storeFromVault({ save: async () => {} }), TypeError);
});
