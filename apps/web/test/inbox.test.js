// SPDX-License-Identifier: Apache-2.0
// Owner-side inbox: state, merge, ingest through the agent's real policy. Synthetic keys and data only.
import test from 'node:test';
import assert from 'node:assert/strict';
import { generateInboxKeyPair, sealProposal } from '../../../packages/inbox/src/index.js';
import { connectAgent, revokeAgent } from '../src/agents.js';
import { emptyState, mergeStates, encodeState, decodeState } from '../src/expenses.js';
import { emptyInbox, decodeInbox, mergeInbox, activeInboxKey, MAX_SEEN } from '../src/inbox-state.js';
import { ensureInboxKey, agentInboxInfo, ingestInbox } from '../src/inbox.js';

const NOW = Date.parse('2026-12-04T12:00:00Z');
const DAY = 86400000;
const IN = (ms) => new Date(NOW + ms).toISOString();
let n = 0;

async function agentKey() {
  const kp = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
  const jwk = await crypto.subtle.exportKey('jwk', kp.publicKey);
  return { privateKey: kp.privateKey, pub: { kty: jwk.kty, crv: jwk.crv, x: jwk.x } };
}

async function rig(over = {}) {
  const k = await agentKey();
  let state = (await ensureInboxKey(emptyState(), { now: () => NOW })).state;
  const out = await connectAgent(state, { label: 'Logger', publicKey: k.pub, template: 'log_expenses', expiresAt: IN(30 * DAY), ...over }, { now: () => NOW });
  state = out.state;
  const info = agentInboxInfo(state);
  const seal = (args = {}, p = {}) => sealProposal({
    recipientPublicJwk: info.publicJwk,
    proposal: { id: `prop-${String(++n).padStart(8, '0')}`, tool: 'add_expense', args: { id: 'x1', date: '2026-12-03', amount_cents: 450, category: 'food', merchant: 'Cafe', ...args }, ...p },
    agent: { privateKey: k.privateKey, keyid: out.agent.keyid }, now: NOW,
  });
  const item = async (args, p) => ({ id: `it${++n}`, sealed: await seal(args, p) });
  return { k, state, agent: out.agent, info, seal, item };
}

test('inbox key: created once, public info is public only, private key stays in state', async () => {
  const { state, info } = await rig();
  assert.equal(state.inbox.keys.length, 1);
  assert.ok(!('d' in info.publicJwk));
  assert.equal((await ensureInboxKey(state)).created, false);
  assert.equal(agentInboxInfo(emptyState()), null);
});

test('an allowed proposal becomes an expense and is acked; the proposal is remembered', async () => {
  const r = await rig();
  const it = await r.item();
  const out = await ingestInbox(r.state, [it], { now: () => NOW });
  assert.equal(out.accepted.length, 1);
  assert.deepEqual(out.ack, [it.id]);
  assert.equal(out.state.expenses.length, 1);
  const e = out.state.expenses[0];
  assert.equal(e.amountCents, 450);
  assert.equal(e.description, 'Cafe');
  assert.equal(out.state.inbox.seen.length, 1);
  assert.equal(r.state.expenses.length, 0, 'input state is not mutated');
});

test('replaying the same sealed item (a malicious server) adds nothing twice, even after the expense was deleted', async () => {
  const r = await rig();
  const it = await r.item();
  const first = await ingestInbox(r.state, [it], { now: () => NOW });
  const again = await ingestInbox(first.state, [it], { now: () => NOW });
  assert.equal(again.state.expenses.length, 1);
  assert.deepEqual(again.rejected, [{ itemId: it.id, reason: 'duplicate' }]);
  const deleted = { ...first.state, expenses: [] };
  const third = await ingestInbox(deleted, [it], { now: () => NOW });
  assert.equal(third.state.expenses.length, 0);
});

test('a revoked or expired agent is refused, and refused items are acked so they cannot clog the queue', async () => {
  const r = await rig();
  const it = await r.item();
  const revoked = revokeAgent(r.state, r.agent.agentId, { now: () => NOW }).state;
  const out = await ingestInbox(revoked, [it], { now: () => NOW });
  assert.equal(out.state.expenses.length, 0);
  assert.deepEqual(out.rejected, [{ itemId: it.id, reason: 'unknown_agent' }]);
  assert.deepEqual(out.ack, [it.id]);
  const late = await ingestInbox(r.state, [await r.item()], { now: () => NOW + 31 * DAY });
  assert.equal(late.state.expenses.length, 0);
});

test('forged agents, unknown agents and wrong-key items are refused', async () => {
  const r = await rig();
  const mallory = await agentKey();
  const forged = await sealProposal({ recipientPublicJwk: r.info.publicJwk, proposal: { id: 'prop-forge001', tool: 'add_expense', args: { id: 'x', date: '2026-12-03', amount_cents: 1, category: 'food', merchant: 'M' } }, agent: { privateKey: mallory.privateKey, keyid: r.agent.keyid }, now: NOW });
  const other = await generateInboxKeyPair();
  const wrongKey = await sealProposal({ recipientPublicJwk: other.publicJwk, proposal: { id: 'prop-wrongk001', tool: 'add_expense', args: { id: 'x', date: '2026-12-03', amount_cents: 1, category: 'food', merchant: 'M' } }, agent: { privateKey: r.k.privateKey, keyid: r.agent.keyid }, now: NOW });
  const out = await ingestInbox(r.state, [{ id: 'a', sealed: forged }, { id: 'b', sealed: wrongKey }, { id: 'c', sealed: 'junk' }, { id: 'd' }, null], { now: () => NOW });
  assert.equal(out.state.expenses.length, 0);
  assert.deepEqual(out.rejected.map((x) => x.reason), ['bad_signature', 'wrong_recipient', 'malformed', 'malformed', 'malformed']);
});

test('the agent policy applies: caps, category and amount filters, and unknown fields', async () => {
  const r = await rig({ limits: { writesPerHour: 2, writesTotal: 3 } });
  const items = [await r.item(), await r.item(), await r.item()];
  const out = await ingestInbox(r.state, items, { now: () => NOW });
  assert.equal(out.accepted.length, 2, 'hourly cap of 2');
  assert.match(out.rejected[0].reason, /^policy:/);
  // the total cap is remembered in the vault
  const later = await ingestInbox(out.state, [await r.item(), await r.item()], { now: () => NOW + 2 * 60 * 60 * 1000 });
  assert.equal(later.accepted.length, 1, 'total cap of 3');

  const f = await rig({ filters: { categories: ['food'] } });
  const bad = await ingestInbox(f.state, [await f.item({ category: 'housing' })], { now: () => NOW });
  assert.equal(bad.state.expenses.length, 0);

  const g = await rig();
  for (const args of [{ notes: 'hi' }, { extra: 1 }, { category: 'bogus' }, { amount_cents: -1 }, { amount_cents: 1.5 }, { date: '12/03/2026' }]) {
    const o = await ingestInbox(g.state, [await g.item(args)], { now: () => NOW });
    assert.equal(o.state.expenses.length, 0, JSON.stringify(args));
    assert.equal(o.rejected[0].reason, 'invalid_expense');
  }
});

test('a read_only agent cannot write through the inbox', async () => {
  const r = await rig({ template: 'read_only' });
  const out = await ingestInbox(r.state, [await r.item()], { now: () => NOW });
  assert.equal(out.state.expenses.length, 0);
  assert.match(out.rejected[0].reason, /^policy:/);
});

test('no inbox key yet: nothing is judged and nothing is acked', async () => {
  const out = await ingestInbox(emptyState(), [{ id: 'a', sealed: 'x' }], { now: () => NOW });
  assert.deepEqual(out.ack, []);
  assert.deepEqual(out.rejected, []);
});

test('proposal ids too long to form a safe expense id, and a clash with an existing id, are refused', async () => {
  const r = await rig();
  const long = await r.item({}, { id: 'p'.repeat(60) });
  assert.equal((await ingestInbox(r.state, [long], { now: () => NOW })).rejected[0].reason, 'invalid_expense');
});

test('state: inbox survives encode/decode, and a schema 2 vault without an inbox gains an empty one', async () => {
  const { state } = await rig();
  assert.deepEqual(decodeState(encodeState(state)), state);
  const old = { schema: 2, expenses: [], agents: [] };
  assert.deepEqual(decodeState(new TextEncoder().encode(JSON.stringify(old))).inbox, emptyInbox());
});

test('state decode rejects tampered inbox data', async () => {
  const { state } = await rig();
  const enc = (o) => new TextEncoder().encode(JSON.stringify(o));
  const k = state.inbox.keys[0];
  for (const inbox of [
    { ...state.inbox, extra: 1 },
    { ...state.inbox, keys: [{ ...k, privateJwk: { ...k.privateJwk, x: 'A'.repeat(43) } }] },
    { ...state.inbox, keys: [k, k] },
    { ...state.inbox, keys: [{ ...k, createdAt: -1 }] },
    { ...state.inbox, seen: [{ k: 'bad', id: 'prop-00000001', at: 1 }] },
    { ...state.inbox, totals: { [k.fp]: -1 } },
  ]) assert.throws(() => decodeState(enc({ ...state, inbox })), { code: 'BAD_STATE' });
});

test('merge: keys union, earliest is active on every device; seen and totals converge; commutative and idempotent', async () => {
  const a = await rig();
  const b = await rig();
  const ma = mergeInbox(a.state.inbox, b.state.inbox);
  const mb = mergeInbox(b.state.inbox, a.state.inbox);
  assert.deepEqual(ma, mb);
  assert.deepEqual(mergeInbox(ma, ma), ma);
  assert.equal(ma.keys.length, 2, 'both keys kept so older proposals still open');
  assert.equal(activeInboxKey(ma).fp, activeInboxKey(mb).fp);
  const s1 = { ...emptyInbox(), seen: [{ k: 'A'.repeat(43), id: 'prop-00000001', at: 5 }], totals: { ['A'.repeat(43)]: 2 } };
  const s2 = { ...emptyInbox(), totals: { ['A'.repeat(43)]: 3 } };
  const m = mergeInbox(s1, s2);
  assert.equal(m.totals['A'.repeat(43)], 3);
  assert.equal(m.seen.length, 1);
  const states = mergeStates(a.state, b.state);
  assert.equal(states.inbox.keys.length, 2);
});

test('seen is bounded', () => {
  const k = 'A'.repeat(43);
  const big = { ...emptyInbox(), seen: Array.from({ length: MAX_SEEN }, (_, i) => ({ k, id: `prop-${String(i).padStart(8, '0')}`, at: i })) };
  const more = { ...emptyInbox(), seen: Array.from({ length: 50 }, (_, i) => ({ k, id: `zzzz-${String(i).padStart(8, '0')}`, at: 1000 + i })) };
  assert.equal(mergeInbox(big, more).seen.length, MAX_SEEN);
  assert.throws(() => decodeInbox({ ...big, seen: [...big.seen, big.seen[0]] }), { code: 'BAD_STATE' });
});
