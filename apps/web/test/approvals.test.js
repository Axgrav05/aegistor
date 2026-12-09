// Approval queue: hostile text stays inert, timeout/hidden/lock/stale all deny, no batching, daily cap.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createApprovals } from '../src/approvals.js';
import { createBridge, createFakeStore, createFakePolicy } from '../../../packages/mcp-bridge/src/index.js';

function clock() {
  let t = 1_000_000; const timers = [];
  return {
    now: () => t,
    setTimer: (f, ms) => { const x = { f, at: t + ms, live: true }; timers.push(x); return x; },
    clearTimer: (x) => { if (x) x.live = false; },
    advance(ms) { t += ms; for (const x of timers.filter((y) => y.live && y.at <= t)) { x.live = false; x.f(); } },
  };
}
const REQ = (o = {}) => ({ agentId: 'ag1', tool: 'update_expense', nonce: 'n'.repeat(32), requestDigest: 'd'.repeat(64),
  display: { title: 'Approve update_expense?', lines: ['Agent: ag1', 'Tool: update_expense'], requestId: 'dddddddddddd' }, ...o });

test('approve echoes the nonce and digest; decline and stale ids do nothing', async () => {
  const c = clock(); const a = createApprovals({ ...c });
  const p = a.hook(REQ());
  const cur = a.current();
  assert.equal(cur.title, 'Approve update_expense?');
  assert.equal(a.decide('wrong-id', true), false);
  assert.equal(a.pending, 1);
  assert.equal(a.decide(cur.id, 'yes'), false, 'only a real boolean decides');
  assert.equal(a.decide(cur.id, true), true);
  assert.deepEqual(await p, { approved: true, nonce: 'n'.repeat(32), requestDigest: 'd'.repeat(64) });
  assert.equal(a.decide(cur.id, true), false, 'a decision cannot be replayed');
  const q = a.hook(REQ());
  a.decide(a.current().id, false);
  assert.equal(await q, false);
});

test('timeout denies, and a late click afterwards does nothing', async () => {
  const c = clock(); const a = createApprovals({ ...c, timeoutMs: 1000 });
  const p = a.hook(REQ());
  const id = a.current().id;
  c.advance(1001);
  assert.equal(await p, false);
  assert.equal(a.current(), null);
  assert.equal(a.decide(id, true), false);
});

test('queue: one prompt at a time; a click on prompt 1 cannot approve prompt 2; its clock starts when it is shown', async () => {
  const c = clock(); const a = createApprovals({ ...c, timeoutMs: 1000 });
  const p1 = a.hook(REQ({ nonce: '1'.repeat(32) }));
  const p2 = a.hook(REQ({ nonce: '2'.repeat(32) }));
  const first = a.current();
  assert.equal(first.queued, 1);
  c.advance(900);
  assert.equal(a.decide(first.id, true), true);
  const second = a.current();
  assert.notEqual(second.id, first.id);
  assert.equal(a.decide(first.id, true), false, 'stale click cannot approve the next prompt');
  c.advance(900); // 1800ms since p2 was requested, but only 900 since it was shown
  assert.equal(a.pending, 1);
  assert.equal((await p1).approved, true);
  c.advance(200);
  assert.equal(await p2, false);
});

test('a full queue denies immediately (no pile-up)', async () => {
  const c = clock(); const a = createApprovals({ ...c, maxQueued: 1 });
  a.hook(REQ()); a.hook(REQ());
  assert.equal(await a.hook(REQ()), false);
  assert.equal(a.pending, 2);
  a.cancelAll('test');
});

test('hidden tab denies new requests; cancelAll (lock/hidden/disconnect) denies everything pending', async () => {
  let visible = false; const c = clock();
  const a = createApprovals({ ...c, isVisible: () => visible });
  assert.equal(await a.hook(REQ()), false, 'nobody can see it: deny');
  visible = true;
  const p1 = a.hook(REQ()); const p2 = a.hook(REQ());
  a.cancelAll('locked');
  assert.equal(await p1, false); assert.equal(await p2, false);
  assert.equal(a.current(), null);
  a.disable();
  assert.equal(await a.hook(REQ()), false);
});

test('daily cap per agent; another agent is unaffected; the window rolls', async () => {
  const c = clock(); const a = createApprovals({ ...c, maxPerAgentPerDay: 3 });
  for (let i = 0; i < 3; i++) { const p = a.hook(REQ()); a.decide(a.current().id, false); await p; }
  assert.equal(await a.hook(REQ()), false, 'fourth prompt in a day is refused without bothering the user');
  assert.equal(a.pending, 0);
  const other = a.hook(REQ({ agentId: 'ag2' })); assert.equal(a.pending, 1); a.decide(a.current().id, true); await other;
  c.advance(86400000 + 1);
  const again = a.hook(REQ()); assert.equal(a.pending, 1); a.cancelAll(); await again;
});

test('hostile display text is clipped and only ever strings; agent fingerprint shown from the vault, not the request', () => {
  const c = clock();
  const a = createApprovals({ ...c, describeAgent: (id) => (id === 'ag1' ? { label: 'Budget helper', fingerprint: 'AB12 CD34' } : null) });
  a.hook(REQ({ display: { title: 'T'.repeat(500), lines: Array.from({ length: 100 }, () => 'L'.repeat(1000)), requestId: 'x'.repeat(100), fingerprint: 'FORGED' } }));
  const cur = a.current();
  assert.ok(cur.title.length <= 123);
  assert.equal(cur.lines.length, 40);
  assert.ok(cur.lines.every((l) => l.length <= 303));
  assert.ok(cur.requestId.length <= 27);
  assert.equal(cur.fingerprint, 'AB12 CD34');
  assert.equal(cur.agentLabel, 'Budget helper');
  a.cancelAll();
  a.hook(REQ({ display: { title: { evil: 1 }, lines: 'nope', requestId: 5 } }));
  const bad = a.current();
  assert.equal(bad.title, 'Approve this request?'); assert.deepEqual(bad.lines, []); assert.equal(bad.requestId, '');
  a.cancelAll();
});

test('with the real bridge: an "ask" tool call waits for the human, runs on approve, and is denied on decline or timeout', async () => {
  const c = clock(); const a = createApprovals({ ...c, timeoutMs: 1000 });
  const bridge = createBridge({ agentId: 'ag1', store: createFakeStore(), policy: createFakePolicy(), approve: a.hook, approveTimeoutMs: 60000 });
  const rpc = (method, params, id) => bridge.handleMessage({ jsonrpc: '2.0', id, method, params });
  await rpc('initialize', {}, 1);
  await bridge.handleMessage({ jsonrpc: '2.0', method: 'notifications/initialized' });
  const args = { idempotency_key: 'key-00000001', id: 'e1', patch: { merchant: 'Changed' } };
  const call = (k) => rpc('tools/call', { name: 'update_expense', arguments: { ...args, idempotency_key: k } }, k);
  const r1 = call('key-00000001');
  await new Promise((r) => setImmediate(r));
  assert.ok(a.current(), 'the request is waiting for the human');
  assert.equal(a.current().lines[0], 'Agent: ag1');
  a.decide(a.current().id, true);
  assert.equal((await r1).result.isError, false);
  const r2 = call('key-00000002');
  await new Promise((r) => setImmediate(r));
  a.decide(a.current().id, false);
  assert.match((await r2).result.content[0].text, /Denied/);
  const r3 = call('key-00000003');
  await new Promise((r) => setImmediate(r));
  c.advance(1001);
  assert.match((await r3).result.content[0].text, /Denied/);
});
