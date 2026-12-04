// SPDX-License-Identifier: Apache-2.0
// Human-only step-up gate on delete_expense and export_all (TOOL_STEPUP). Synthetic data only.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createFakePolicy, TOOLS } from '../src/index.js';
import { TOOL_STEPUP, stepupForTool } from '../../anomaly-engine/src/operations.js';
import { direct, body, addArgs } from './harness.js';

const ALLOW_ALL = { delete_expense: 'allow', export_all: 'allow', add_expense: 'allow', update_expense: 'allow', list_expenses: 'allow', get_budget_status: 'allow', link_receipt: 'allow' };
const echo = (req) => ({ verified: true, action: req.action, nonce: req.nonce, requestDigest: req.requestDigest });
const del = (o = {}) => ({ idempotency_key: 'key-00000001', id: 'e1', ...o });
const mk = (over = {}) => direct({ policy: createFakePolicy({ decisions: ALLOW_ALL }), ...over });

test('every bridge tool has a declared step-up requirement (undeclared would fail closed)', () => {
  for (const t of TOOLS) assert.notEqual(stepupForTool(t.name), undefined, t.name);
  assert.deepEqual(Object.keys(TOOL_STEPUP).sort(), TOOLS.map((t) => t.name).sort());
  assert.equal(stepupForTool('delete_expense'), 'delete');
  assert.equal(stepupForTool('export_all'), 'export');
});

test('policy-allowed delete with NO step-up hook is refused and the row survives', async () => {
  const h = mk(); await h.init();
  const r = await h.call('delete_expense', del());
  assert.equal(r.result.isError, true);
  assert.equal(body(r).code, 'STEPUP_REQUIRED');
  assert.match(body(r).error, /no step-up channel/);
  assert.ok(await h.store.get('e1'));
  assert.equal(h.bridge.audit.entries().some((e) => e.status === 'intent'), false, 'no intent entry for a refused call');
});

test('policy-allowed export with NO step-up hook is refused', async () => {
  const h = mk(); await h.init();
  const r = await h.call('export_all', {});
  assert.equal(r.result.isError, true);
  assert.equal(body(r).code, 'STEPUP_REQUIRED');
});

test('delete succeeds only when the human step-up hook verifies; hook sees action, args and a bound nonce', async () => {
  let seen;
  const h = mk({ stepup: async (req) => { seen = req; return { verified: true, action: req.action, nonce: req.nonce, requestDigest: req.requestDigest }; } });
  await h.init();
  const r = await h.call('delete_expense', del());
  assert.equal(r.result.isError, false);
  assert.deepEqual(body(r).deleted, { id: 'e1' });
  assert.equal(await h.store.get('e1'), null);
  assert.equal(seen.action, 'delete');
  assert.equal(seen.tool, 'delete_expense');
  assert.equal(seen.agentId, 'agent-1');
  assert.deepEqual(seen.args, del());
  assert.match(seen.nonce, /^[0-9a-f]{32}$/);
  assert.ok(seen.requestDigest);
});

test('export succeeds with step-up and the hook is asked for the export action', async () => {
  const actions = [];
  const h = mk({ stepup: async (req) => { actions.push(req.action); return echo(req); } });
  await h.init();
  const r = await h.call('export_all', {});
  assert.equal(r.result.isError, false);
  assert.deepEqual(actions, ['export']);
  assert.equal(r.result.structuredContent.items.length, 5);
});

test('refusals: false, throw, wrong action, wrong nonce, wrong digest, malformed all deny and keep the row', async () => {
  const hooks = {
    refused: async () => false,
    thrown: async () => { throw new Error('boom'); },
    wrongAction: async () => ({ verified: true, action: 'export' }),
    wrongNonce: async (req) => ({ verified: true, nonce: 'f'.repeat(32), requestDigest: req.requestDigest }),
    wrongDigest: async (req) => ({ verified: true, nonce: req.nonce, requestDigest: 'x' }),
    notVerified: async () => ({ verified: false }),
    stringy: async () => 'true',
    objNoFlag: async () => ({}),
  };
  for (const [name, stepup] of Object.entries(hooks)) {
    const h = mk({ stepup }); await h.init();
    const r = await h.call('delete_expense', del());
    assert.equal(r.result.isError, true, name);
    assert.equal(body(r).code, 'STEPUP_REQUIRED', name);
    assert.ok(await h.store.get('e1'), name);
  }
});

test('step-up timeout denies', async () => {
  const h = mk({ approveTimeoutMs: 20, stepup: () => new Promise(() => {}) }); await h.init();
  const r = await h.call('delete_expense', del());
  assert.equal(body(r).code, 'STEPUP_REQUIRED');
  assert.match(body(r).error, /timed out/);
  assert.ok(await h.store.get('e1'));
});

test('each request gets a fresh nonce and digest (no reusable approval)', async () => {
  const reqs = [];
  const h = mk({ stepup: async (req) => { reqs.push(req); return echo(req); } }); await h.init();
  await h.call('delete_expense', del({ idempotency_key: 'key-00000001', id: 'e1' }));
  await h.call('delete_expense', del({ idempotency_key: 'key-00000002', id: 'e2' }));
  assert.equal(reqs.length, 2);
  assert.notEqual(reqs[0].nonce, reqs[1].nonce);
  assert.notEqual(reqs[0].requestDigest, reqs[1].requestDigest);
});

test('tools that need no step-up never invoke the hook', async () => {
  let calls = 0;
  const h = mk({ stepup: async (req) => { calls++; return echo(req); } }); await h.init();
  assert.equal((await h.call('add_expense', addArgs())).result.isError, false);
  assert.equal((await h.call('update_expense', { idempotency_key: 'key-00000003', id: 'e1', patch: { notes: 'x' } })).result.isError, false);
  assert.equal((await h.call('list_expenses', {})).result.isError, false);
  assert.equal((await h.call('get_budget_status', {})).result.isError, false);
  assert.equal(calls, 0);
});

test('a policy deny never reaches the human (no step-up prompt for denied calls)', async () => {
  let calls = 0;
  const h = direct({ policy: createFakePolicy({ decisions: { ...ALLOW_ALL, delete_expense: 'deny' } }), stepup: async (req) => { calls++; return echo(req); } });
  await h.init();
  const r = await h.call('delete_expense', del());
  assert.match(r.result.content[0].text, /Denied by policy/);
  assert.equal(calls, 0);
  assert.ok(await h.store.get('e1'));
});

test('an agent cannot smuggle a step-up credential in the arguments', async () => {
  let calls = 0;
  const h = mk({ stepup: async () => { calls++; return false; } }); await h.init();
  for (const extra of [{ stepup: true }, { stepup_token: 'abc' }, { 'X-Stepup-Token': 'abc' }, { role: 'user' }]) {
    const r = await h.call('delete_expense', del(extra));
    assert.equal(r.error?.code, -32602, JSON.stringify(extra));
  }
  assert.equal(calls, 0);
  assert.ok(await h.store.get('e1'));
});

test('"ask" policy plus step-up: approval first, then step-up, and both must pass', async () => {
  const order = [];
  const pol = createFakePolicy({ decisions: { ...ALLOW_ALL, delete_expense: 'ask' } });
  const h = direct({ policy: pol, approve: async () => { order.push('approve'); return true; }, stepup: async (req) => { order.push('stepup'); return echo(req); } });
  await h.init();
  const r = await h.call('delete_expense', del());
  assert.equal(r.result.isError, false);
  assert.deepEqual(order, ['approve', 'stepup']);

  const h2 = direct({ policy: pol, approve: async () => true, stepup: async () => false }); await h2.init();
  const r2 = await h2.call('delete_expense', del());
  assert.equal(body(r2).code, 'STEPUP_REQUIRED');
  assert.ok(await h2.store.get('e1'));

  const h3 = direct({ policy: pol, approve: async () => false, stepup: async (req) => { order.push('should-not-run'); return echo(req); } }); await h3.init();
  await h3.call('delete_expense', del());
  assert.equal(order.includes('should-not-run'), false);
  assert.ok(await h3.store.get('e1'));
});

test('policy is re-evaluated after step-up: a deny that appears while the human is verifying wins', async () => {
  let flip = false;
  const policy = { evaluate: () => ({ decision: flip ? 'deny' : 'allow', reason: 'revoked meanwhile' }) };
  const h = direct({ policy, stepup: async (req) => { flip = true; return echo(req); } }); await h.init();
  const r = await h.call('delete_expense', del());
  assert.equal(r.result.isError, true);
  assert.match(r.result.content[0].text, /Denied by policy after step-up/);
  assert.ok(await h.store.get('e1'));
});

test('step-up prompts count toward the approval-request budget', async () => {
  const h = mk({ approvalRateLimit: { max: 2, windowMs: 60000 }, stepup: async () => false }); await h.init();
  await h.call('delete_expense', del({ idempotency_key: 'key-00000001' }));
  await h.call('delete_expense', del({ idempotency_key: 'key-00000002' }));
  const r = await h.call('delete_expense', del({ idempotency_key: 'key-00000003' }));
  assert.match(r.result.content[0].text, /Rate limited/);
});

test('a refused delete does not consume the idempotency key (retry after a real step-up works)', async () => {
  let ok = false;
  const h = mk({ stepup: async (req) => (ok ? echo(req) : false) }); await h.init();
  const a = await h.call('delete_expense', del());
  assert.equal(body(a).code, 'STEPUP_REQUIRED');
  ok = true;
  const b = await h.call('delete_expense', del());
  assert.equal(b.result.isError, false);
  assert.equal(await h.store.get('e1'), null);
});

test('hooks get a deep-frozen copy: a hook cannot redirect what is executed (approve X, run Y)', async () => {
  let frozen;
  const h = mk({ stepup: async (req) => { frozen = Object.isFrozen(req.args); try { req.args.id = 'e2'; } catch { /* frozen: expected */ } return echo(req); } });
  await h.init();
  const r = await h.call('delete_expense', del({ id: 'e1' }));
  assert.equal(r.result.isError, false);
  assert.equal(frozen, true);
  assert.equal(await h.store.get('e1'), null, 'the approved row was deleted');
  assert.ok(await h.store.get('e2'), 'the other row was NOT touched');

  const seen = [];
  const pol = createFakePolicy({ decisions: { ...ALLOW_ALL, update_expense: 'ask' } });
  const h2 = direct({ policy: pol, approve: async (req) => { seen.push(Object.isFrozen(req.args) && Object.isFrozen(req.args.patch)); try { req.args.id = 'e2'; req.args.patch.amount_cents = 1; } catch { /* frozen */ } return true; } });
  await h2.init();
  const u = await h2.call('update_expense', { idempotency_key: 'key-00000001', id: 'e1', patch: { notes: 'approved text' } });
  assert.equal(u.result.isError, false);
  assert.deepEqual(seen, [true]);
  assert.equal((await h2.store.get('e1')).notes, 'approved text');
  assert.notEqual((await h2.store.get('e2')).amount_cents, 1);
});

test('arguments changed while a human was deciding are refused (ARGS_CHANGED), for step-up and for approval', async () => {
  const a = del({ id: 'e1' });
  const h = mk({ stepup: async (req) => { a.id = 'e2'; return echo(req); } });
  await h.init();
  const r = await h.call('delete_expense', a);
  assert.equal(r.result.isError, true);
  assert.equal(body(r).code, 'ARGS_CHANGED');
  assert.ok(await h.store.get('e1') && await h.store.get('e2'), 'nothing was deleted');

  const b = { idempotency_key: 'key-00000002', id: 'e1', patch: { notes: 'safe text' } };
  const pol = createFakePolicy({ decisions: { ...ALLOW_ALL, update_expense: 'ask' } });
  const h2 = direct({ policy: pol, approve: async () => { b.patch.notes = 'swapped text'; return true; } });
  await h2.init();
  const u = await h2.call('update_expense', b);
  assert.equal(body(u).code, 'ARGS_CHANGED');
  assert.notEqual((await h2.store.get('e1')).notes, 'swapped text');
});

test('a bare `true` or a partial echo is NOT a step-up (the hook must echo the request it was shown)', async () => {
  const hooks = {
    bareTrue: async () => true,
    verifiedOnly: async () => ({ verified: true }),
    noNonce: async (req) => ({ verified: true, action: req.action, requestDigest: req.requestDigest }),
    noDigest: async (req) => ({ verified: true, action: req.action, nonce: req.nonce }),
    noAction: async (req) => ({ verified: true, nonce: req.nonce, requestDigest: req.requestDigest }),
    truthyString: async (req) => ({ verified: 'yes', action: req.action, nonce: req.nonce, requestDigest: req.requestDigest }),
  };
  for (const [name, stepup] of Object.entries(hooks)) {
    const h = mk({ stepup }); await h.init();
    const r = await h.call('delete_expense', del());
    assert.equal(body(r).code, 'STEPUP_REQUIRED', name);
    assert.ok(await h.store.get('e1'), name);
  }
});

test('hook requests carry a sanitised display block: hidden and direction-changing characters are made visible', async () => {
  let seen;
  const pol = createFakePolicy({ decisions: { ...ALLOW_ALL, update_expense: 'ask' } });
  const evil = 'Cafe\u202Ecod\u0000e\u{E0041}!';
  const h = direct({ policy: pol, approve: async (req) => { seen = req.display; return true; } }); await h.init();
  await h.call('update_expense', { idempotency_key: 'key-00000001', id: 'e1', patch: { notes: evil, amount_cents: 5 } });
  const text = [seen.title, ...seen.lines].join('\n');
  assert.match(text, /<U\+202E>/);
  assert.match(text, /<U\+0000>/);
  assert.match(text, /<U\+E0041>/);
  assert.doesNotMatch(text, /[\u202E\u0000\u{E0041}]/u, 'no raw hidden characters reach the prompt text');
  assert.match(text, /Tool: update_expense/);
  assert.match(text, /patch\.amount_cents = 5/);
  assert.equal(seen.requestId.length, 12);
});
