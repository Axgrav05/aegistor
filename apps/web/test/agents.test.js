// SPDX-License-Identifier: Apache-2.0
// "Connect an agent": pure logic. Synthetic keys and data only.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import {
  AGENT_TEMPLATES, GRANTABLE_SCOPES, MAX_ACTIVE_AGENTS, MAX_AGENT_RECORDS, AgentError,
  parsePublicKey, keyThumbprint, parseExpiry, parseSignatureAgent, buildAgentPolicy, connectAgent, revokeAgent,
  listAgents, decideForAgent, agentKeysSecret, mergeAgents, decodeAgents, validateAgentRecord, agentStatus,
} from '../src/agents.js';
import { emptyState, mergeStates, encodeState, decodeState } from '../src/expenses.js';
import { parseAgentKeys, createEnvKeyResolver } from '../../worker/src/keys.js';

const NOW = Date.parse('2026-12-04T12:00:00Z');
const DAY = 86400000;
const IN = (ms) => new Date(NOW + ms).toISOString();
const code = (c) => ({ name: 'AgentError', code: c });

async function newKey() {
  const { publicKey } = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
  const jwk = await crypto.subtle.exportKey('jwk', publicKey);
  return { kty: jwk.kty, crv: jwk.crv, x: jwk.x };
}
const base = async (o = {}) => ({ label: 'Claude desktop', publicKey: await newKey(), template: 'log_expenses', expiresAt: IN(30 * DAY), ...o });
const connect = async (state = emptyState(), o = {}, t = NOW) => connectAgent(state, await base(o), { now: () => t });
const req = (o) => ({ tool: 'list_expenses', scope: 'read:expenses', ...o });
const ctr = { writesThisHour: 0, writesTotal: 0 };

test('parsePublicKey: accepts a JWK object, JSON text, or the bare x; strips extras', async () => {
  const k = await newKey();
  assert.deepEqual(parsePublicKey(k), k);
  assert.deepEqual(parsePublicKey(JSON.stringify({ ...k, kid: 'abc', use: 'sig' })), k);
  assert.deepEqual(parsePublicKey(`  ${k.x} `), k);
});

test('parsePublicKey: rejects private material, wrong types and non-canonical keys', async () => {
  const k = await newKey();
  const badInputs = [
    { ...k, d: 'AAAA' }, JSON.stringify({ ...k, d: 'x' }), { ...k, kty: 'EC' }, { ...k, crv: 'X25519' }, { ...k, x: 'short' },
    { ...k, x: k.x.slice(0, 42) + '!' }, { kty: 'OKP', crv: 'Ed25519' }, 'not json', '', null, undefined, 42, [], [k], {},
    { ...k, x: k.x.slice(0, 42) + (k.x.at(-1) === 'A' ? 'B' : 'A') }, // different last char: non-canonical or other key
  ];
  for (const b of badInputs) {
    try { const r = parsePublicKey(b); if (typeof b === 'object' && b?.x && b.x !== k.x) assert.notDeepEqual(r, k); else assert.fail(`accepted ${JSON.stringify(b)}`); } catch (e) { assert.equal(e.code, 'BAD_KEY'); }
  }
});

test('keyThumbprint is RFC 7638 and deterministic', async () => {
  const k = await newKey();
  const expect = createHash('sha256').update(`{"crv":"Ed25519","kty":"OKP","x":"${k.x}"}`).digest('base64url');
  assert.equal(await keyThumbprint(k), expect);
  assert.equal(await keyThumbprint(k), await keyThumbprint({ ...k }));
});

test('parseExpiry: required, tz-aware, between 1 hour and 366 days', () => {
  assert.equal(parseExpiry(IN(2 * 3600000), NOW), IN(2 * 3600000));
  assert.equal(parseExpiry('2027-01-01T00:00:00+02:00', NOW), '2026-12-31T22:00:00.000Z');
  for (const bad of [undefined, null, 5, '', 'tomorrow', '2027-01-01', '2027-01-01T00:00:00', IN(-DAY), IN(30 * 60000), IN(400 * DAY), '2026-02-30T00:00:00Z']) {
    assert.throws(() => parseExpiry(bad, NOW), code('INVALID'), String(bad));
  }
  assert.doesNotThrow(() => parseExpiry(IN(366 * DAY), NOW));
  assert.throws(() => parseExpiry(IN(366 * DAY + 1000), NOW), code('INVALID'));
});

test('parseSignatureAgent: optional plain https origin only', () => {
  assert.equal(parseSignatureAgent(undefined), null);
  assert.equal(parseSignatureAgent(''), null);
  assert.equal(parseSignatureAgent(' https://agent.example '), 'https://agent.example');
  assert.equal(parseSignatureAgent('https://agent.example/'), 'https://agent.example');
  for (const bad of ['http://agent.example', 'https://u:p@agent.example', 'https://agent.example/path', 'https://agent.example?q=1', 'https://agent.example#f', 'agent.example', 'javascript:alert(1)']) {
    assert.throws(() => parseSignatureAgent(bad), code('INVALID'), bad);
  }
});

test('templates: read_only has no write or export; log_expenses can append; both validate', () => {
  const o = { agentId: 'a1', label: 'A', expiresAt: IN(DAY) };
  const ro = buildAgentPolicy({ template: 'read_only', ...o });
  assert.ok(ro.ok);
  assert.deepEqual(ro.policy.scopes, ['read:summary', 'read:expenses']);
  const le = buildAgentPolicy({ template: 'log_expenses', ...o });
  assert.ok(le.ok);
  assert.ok(le.policy.scopes.includes('write:append'));
  assert.ok(!le.policy.scopes.includes('write:edit') && !le.policy.scopes.includes('export') && !le.policy.scopes.includes('write:delete') && !le.policy.scopes.includes('write:receipt'));
  assert.ok(!le.policy.allowedTools.includes('link_receipt'));
  assert.deepEqual(le.policy.limits, { writesPerHour: 20, writesTotal: 200 });
});

test('everything_except_delete: edit and export need approval; delete and receipts are absent', () => {
  const r = buildAgentPolicy({ template: 'everything_except_delete', agentId: 'a1', label: 'A', expiresAt: IN(DAY) });
  assert.ok(r.ok);
  assert.ok(r.policy.scopes.includes('write:edit') && r.policy.scopes.includes('export'));
  assert.deepEqual([...r.policy.requireApproval].sort(), ['export', 'write:edit']);
  assert.ok(!r.policy.scopes.includes('write:delete') && !r.policy.allowedTools.includes('delete_expense'));
  assert.ok(!r.policy.scopes.includes('write:receipt') && !r.policy.allowedTools.includes('link_receipt'));
});

test('custom: bounded to grantable scopes; delete and unknown scopes can never be requested', () => {
  const o = { template: 'custom', agentId: 'a1', label: 'A', expiresAt: IN(DAY) };
  const ok = buildAgentPolicy({ ...o, scopes: ['read:summary', 'write:append', 'write:append'] });
  assert.ok(ok.ok);
  assert.deepEqual(ok.policy.scopes, ['read:summary', 'write:append']);
  assert.deepEqual([...ok.policy.allowedTools].sort(), ['add_expense', 'get_budget_status']);
  for (const scopes of [['write:delete'], ['write:receipt'], ['read:summary', 'write:delete'], ['read:summary', 'write:receipt'], ['nope'], [], undefined, 'read:summary', [1]]) {
    assert.equal(buildAgentPolicy({ ...o, scopes }).ok, false, JSON.stringify(scopes));
  }
  assert.equal(GRANTABLE_SCOPES.includes('write:delete'), false);
  assert.equal(GRANTABLE_SCOPES.includes('write:receipt'), false);
  assert.equal(buildAgentPolicy({ template: 'admin', agentId: 'a1', label: 'A', expiresAt: IN(DAY) }).ok, false);
});

test('connectAgent: builds a validated record, never mutates the input state', async () => {
  const s0 = emptyState();
  const { state, agent } = await connect(s0);
  assert.deepEqual(s0.agents, []);
  assert.equal(state.agents.length, 1);
  assert.match(agent.agentId, /^claude-desktop-[a-z0-9]{6}$/);
  assert.equal(agent.revokedAt, null);
  assert.equal(agent.createdAt, NOW);
  assert.equal(agent.keyid, await keyThumbprint(agent.publicKey));
  assert.equal(agent.policy.agentId, agent.agentId);
  assert.equal(agent.signatureAgent, null);
  assert.doesNotThrow(() => validateAgentRecord(agent));
  assert.equal(agentStatus(agent, NOW), 'active');
});

test('connectAgent: input validation and limits', async () => {
  await assert.rejects(connect(emptyState(), { label: '   ' }), code('INVALID'));
  await assert.rejects(connect(emptyState(), { label: 'x'.repeat(121) }), code('INVALID'));
  await assert.rejects(connect(emptyState(), { template: 'root' }), code('INVALID'));
  await assert.rejects(connect(emptyState(), { template: 'custom', scopes: ['write:delete'] }), code('INVALID'));
  await assert.rejects(connect(emptyState(), { expiresAt: undefined }), code('INVALID'));
  await assert.rejects(connect(emptyState(), { expiresAt: IN(-DAY) }), code('INVALID'));
  await assert.rejects(connect(emptyState(), { publicKey: { kty: 'OKP', crv: 'Ed25519', x: 'a'.repeat(43), d: 'secret' } }), code('BAD_KEY'));
  await assert.rejects(connect(emptyState(), { signatureAgent: 'http://x.example' }), code('INVALID'));
  await assert.rejects(connectAgent(emptyState(), null), code('INVALID'));
  // a tampered filter / limit that the policy engine rejects is refused, not stored
  await assert.rejects(connect(emptyState(), { limits: { writesPerHour: -1 } }), code('INVALID'));
});

test('connectAgent: the same key cannot be connected twice, even after revocation', async () => {
  const key = await newKey();
  const { state, agent } = await connect(emptyState(), { publicKey: key });
  await assert.rejects(connect(state, { publicKey: key, label: 'Other name' }), code('DUPLICATE_KEY'));
  const { state: revoked } = revokeAgent(state, agent.agentId, { now: () => NOW + 1 });
  await assert.rejects(connect(revoked, { publicKey: key }), code('DUPLICATE_KEY'));
});

test('connectAgent: active agent cap and record cap', async () => {
  let s = emptyState();
  for (let i = 0; i < MAX_ACTIVE_AGENTS; i++) s = (await connect(s, { label: `agent ${i}` })).state;
  await assert.rejects(connect(s), code('LIMIT'));
  // revoking frees an active slot but the tombstone still counts toward the record cap
  s = revokeAgent(s, s.agents[0].agentId, { now: () => NOW + 1 }).state;
  assert.equal((await connect(s, { label: 'after revoke' })).state.agents.length, MAX_ACTIVE_AGENTS + 1);
  const many = { ...emptyState(), agents: Array.from({ length: MAX_AGENT_RECORDS }, (_, i) => ({ ...s.agents[1], agentId: `x-${i}`, revokedAt: NOW })) };
  await assert.rejects(connect(many), code('LIMIT'));
});

test('signatureAgent is normalised and stored; local-only agents store null', async () => {
  const a = (await connect(emptyState(), { signatureAgent: 'https://Agent.Example/' })).agent;
  assert.equal(a.signatureAgent, 'https://agent.example');
  assert.doesNotThrow(() => validateAgentRecord(a));
});

test('revokeAgent: tombstone, idempotent, unknown id rejected, state not mutated', async () => {
  const { state, agent } = await connect();
  const r1 = revokeAgent(state, agent.agentId, { now: () => NOW + 5000 });
  assert.equal(r1.agent.revokedAt, NOW + 5000);
  assert.equal(state.agents[0].revokedAt, null);
  const r2 = revokeAgent(r1.state, agent.agentId, { now: () => NOW + 9000 });
  assert.equal(r2.agent.revokedAt, NOW + 5000, 'first revocation time is kept');
  assert.equal(r2.state, r1.state);
  assert.throws(() => revokeAgent(state, 'nope'), code('NOT_FOUND'));
  assert.equal(listAgents(r1.state, { now: () => NOW + 6000 })[0].status, 'revoked');
});

test('listAgents: status, newest first, no mutation', async () => {
  let s = (await connect(emptyState(), { label: 'old', expiresAt: IN(2 * 3600000) }, NOW)).state;
  s = (await connect(s, { label: 'new' }, NOW + 1000)).state;
  const l = listAgents(s, { now: () => NOW + 3 * 3600000 });
  assert.deepEqual(l.map((a) => [a.label, a.status]), [['new', 'active'], ['old', 'expired']]);
});

test('decideForAgent: unknown, revoked and expired agents are denied before the policy engine', async () => {
  const { state, agent } = await connect(emptyState(), { template: 'read_only', expiresAt: IN(2 * 3600000) });
  const dec = (id, t, r = req()) => decideForAgent(state, id, r, ctr, { now: () => t });
  assert.equal(dec(agent.agentId, NOW).decision, 'allow');
  assert.equal(dec('ghost', NOW).ruleId, 'agent-unknown');
  assert.equal(dec(agent.agentId, NOW + 2 * 3600000).ruleId, 'agent-expired');
  const rev = revokeAgent(state, agent.agentId, { now: () => NOW + 10 }).state;
  assert.equal(decideForAgent(rev, agent.agentId, req(), ctr, { now: () => NOW + 20 }).ruleId, 'agent-revoked');
  assert.equal(decideForAgent({ ...emptyState() }, agent.agentId, req(), ctr, { now: () => NOW }).ruleId, 'agent-unknown');
});

test('decideForAgent: templates enforce their scopes; delete is denied under EVERY template', async () => {
  const mk = async (template, extra = {}) => (await connect(emptyState(), { template, ...extra })).state;
  const ro = await mk('read_only');
  const le = await mk('log_expenses');
  const ex = await mk('everything_except_delete');
  const add = { tool: 'add_expense', scope: 'write:append', category: 'Dining', date: '2026-12-01', amount: 10 };
  const edit = { tool: 'update_expense', scope: 'write:edit', category: 'Dining', date: '2026-12-01', amount: 10 };
  const exp = { tool: 'export_all', scope: 'export' };
  const del = { tool: 'delete_expense', scope: 'write:delete' };
  const d = (s, r) => decideForAgent(s, s.agents[0].agentId, r, ctr, { now: () => NOW }).decision;
  assert.equal(d(ro, add), 'deny');
  assert.equal(d(le, add), 'allow');
  assert.equal(d(le, edit), 'deny');
  assert.equal(d(le, exp), 'deny');
  assert.equal(d(ex, add), 'allow');
  assert.equal(d(ex, edit), 'ask');
  assert.equal(d(ex, exp), 'ask');
  for (const s of [ro, le, ex, await mk('custom', { scopes: ['read:summary', 'write:append', 'write:edit', 'export'] })]) assert.equal(d(s, del), 'deny');
});

test('decideForAgent: write caps apply', async () => {
  const { state, agent } = await connect(emptyState(), { template: 'log_expenses' });
  const add = { tool: 'add_expense', scope: 'write:append', category: 'Dining', date: '2026-12-01', amount: 5 };
  assert.equal(decideForAgent(state, agent.agentId, add, { writesThisHour: 20, writesTotal: 20 }, { now: () => NOW }).ruleId, 'writes-hour-limit');
});

test('agentKeysSecret: only ACTIVE agents with an origin; the Worker\'s own parser accepts it', async () => {
  let s = emptyState();
  const a = await connect(s, { label: 'a', signatureAgent: 'https://a.example' }); s = a.state;
  const b = await connect(s, { label: 'b', signatureAgent: 'https://a.example' }); s = b.state;
  const c = await connect(s, { label: 'c', signatureAgent: 'https://c.example', expiresAt: IN(2 * 3600000) }); s = c.state;
  s = (await connect(s, { label: 'local only' })).state;
  s = revokeAgent(s, b.agent.agentId, { now: () => NOW + 10 }).state;
  const secret = agentKeysSecret(s, { now: () => NOW + 20 });
  assert.deepEqual(Object.keys(secret).sort(), ['https://a.example', 'https://c.example']);
  assert.deepEqual(secret['https://a.example'].map((k) => k.keyid), [a.agent.keyid]);
  assert.equal(secret['https://a.example'][0].expires, Math.floor(Date.parse(a.agent.policy.expiresAt) / 1000));
  const table = parseAgentKeys(JSON.stringify(secret));
  assert.equal(table.size, 2);
  const resolve = createEnvKeyResolver({ AGENT_KEYS: JSON.stringify(secret) }, () => NOW + 20);
  assert.deepEqual(await resolve('https://a.example', a.agent.keyid), a.agent.publicKey);
  assert.equal(await resolve('https://a.example', b.agent.keyid), null, 'revoked agent is not in the secret');
  // expiry is honoured by the Worker's resolver too
  const later = createEnvKeyResolver({ AGENT_KEYS: JSON.stringify(secret) }, () => NOW + 3 * 3600000);
  assert.equal(await later('https://c.example', c.agent.keyid), null);
  assert.deepEqual(agentKeysSecret(emptyState(), { now: () => NOW }), {});
});

test('mergeAgents: commutative, associative, idempotent; union of both sides', async () => {
  const A = (await connect(emptyState(), { label: 'a' }, NOW)).agent;
  const B = (await connect(emptyState(), { label: 'b' }, NOW + 1)).agent;
  const C = (await connect(emptyState(), { label: 'c' }, NOW + 2)).agent;
  const J = (x) => JSON.stringify(x);
  assert.equal(J(mergeAgents([A], [B])), J(mergeAgents([B], [A])));
  assert.equal(J(mergeAgents(mergeAgents([A], [B]), [C])), J(mergeAgents([A], mergeAgents([B], [C]))));
  assert.equal(J(mergeAgents([A, B], [A, B])), J(mergeAgents([A, B], [])));
  assert.equal(mergeAgents([A], [B]).length, 2);
  assert.deepEqual(mergeAgents(undefined, undefined), []);
});

test('mergeAgents: a revocation always wins, even against a newer record from a stale device', async () => {
  const { state, agent } = await connect();
  const revoked = revokeAgent(state, agent.agentId, { now: () => NOW + 1000 }).agent;
  const stale = { ...agent, updatedAt: NOW + 5000 }; // a "newer" but unrevoked copy
  for (const m of [mergeAgents([revoked], [stale]), mergeAgents([stale], [revoked])]) {
    assert.equal(m.length, 1);
    assert.equal(m[0].revokedAt, NOW + 1000);
  }
  const twice = { ...revoked, revokedAt: NOW + 9000, updatedAt: NOW + 9000 };
  assert.equal(mergeAgents([revoked], [twice])[0].revokedAt, NOW + 1000, 'earliest revocation is kept');
});

test('validateAgentRecord / decodeAgents: strict', async () => {
  const { agent } = await connect();
  const mut = (f) => { const r = structuredClone(agent); f(r); return r; };
  const bads = [
    mut((r) => { r.extra = 1; }), mut((r) => { r.agentId = 'Bad Id'; }), mut((r) => { r.label = ''; }),
    mut((r) => { r.publicKey.d = 'x'; }), mut((r) => { r.keyid = 'short'; }), mut((r) => { r.template = 'root'; }),
    mut((r) => { r.createdAt = 1.5; }), mut((r) => { r.updatedAt = r.createdAt - 1; }), mut((r) => { r.revokedAt = 'x'; }),
    mut((r) => { r.policy.agentId = 'other'; }), mut((r) => { r.policy.label = 'other'; }), mut((r) => { r.policy.scopes.push('write:delete'); }),
    mut((r) => { r.policy.allowedTools.push('delete_expense'); r.policy.scopes.push('write:delete'); }), mut((r) => { r.policy.expiresAt = 'x'; }),
    mut((r) => { r.signatureAgent = 'http://x.example'; }), null, 'x', [],
  ];
  for (const b of bads) assert.throws(() => validateAgentRecord(b), code('BAD_STATE'));
  assert.deepEqual(decodeAgents(undefined), []);
  assert.throws(() => decodeAgents('x'), code('BAD_STATE'));
  assert.throws(() => decodeAgents([agent, agent]), code('BAD_STATE'));
  assert.throws(() => decodeAgents([agent, { ...agent, agentId: 'other-id' }]), code('BAD_STATE'), 'same key twice');
  assert.deepEqual(decodeAgents([agent]), [agent]);
});

test('state: agents survive encode/decode and schema 1 states upgrade', async () => {
  const { state } = await connect();
  assert.deepEqual(decodeState(encodeState(state)), state);
  const enc = (o) => new TextEncoder().encode(JSON.stringify(o));
  assert.deepEqual(decodeState(enc({ schema: 1, expenses: [] })).agents, []);
  assert.throws(() => decodeState(enc({ ...state, agents: [{ ...state.agents[0], policy: { ...state.agents[0].policy, scopes: ['write:delete'] } }] })), { code: 'BAD_STATE' });
});

test('state merge: agents merge across devices and revocation wins', async () => {
  const { state: s1, agent } = await connect();
  const dev2 = revokeAgent(s1, agent.agentId, { now: () => NOW + 100 }).state;
  const other = (await connect(emptyState(), { label: 'phone agent' })).state;
  const m1 = mergeStates(s1, mergeStates(dev2, other));
  const m2 = mergeStates(mergeStates(other, s1), dev2);
  assert.equal(JSON.stringify(m1), JSON.stringify(m2));
  assert.equal(m1.agents.length, 2);
  assert.equal(m1.agents.find((a) => a.agentId === agent.agentId).revokedAt, NOW + 100);
  assert.equal(m1.schema, 2);
});

test('templates list is the documented four and ids are unique', () => {
  assert.deepEqual(AGENT_TEMPLATES.map((t) => t.id), ['read_only', 'log_expenses', 'everything_except_delete', 'custom']);
  assert.ok(AGENT_TEMPLATES.every((t) => t.title && t.description));
  assert.ok(new AgentError('INVALID') instanceof Error);
});

test('labels with control, invisible or direction-changing characters are refused (display spoofing)', async () => {
  const bads = ['Safe\u202Etpircs', 'Trus\u200Bted', 'a\nb', 'a\u0000b', 'a\tb', 'x\u2028y', 'x\u00ADy', 'x\uFEFFy', 'hid\u{E0041}den', 'a\u2066b'];
  for (const label of bads) await assert.rejects(connect(emptyState(), { label }), code('INVALID'), JSON.stringify(label));
  const { agent } = await connect(emptyState(), { label: 'Claude desktop (work)' });
  assert.equal(agent.label, 'Claude desktop (work)');
  // a tampered or older state that already carries such a label is rejected when decoded
  const rec = structuredClone(agent);
  rec.label = 'Safe\u202Etpircs'; rec.policy.label = rec.label;
  assert.throws(() => validateAgentRecord(rec), code('BAD_STATE'));
});

test('weak or malformed public keys are refused at connect: small order, torsion-mixed, not a point', async () => {
  const jwk = (bytes) => ({ kty: 'OKP', crv: 'Ed25519', x: Buffer.from(bytes).toString('base64url') });
  const hex = (h) => Uint8Array.from(Buffer.from(h, 'hex'));
  const weak = [
    hex('0100000000000000000000000000000000000000000000000000000000000000'), // identity: any signature would verify
    hex('ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f'), // order 2
    hex('c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a'), // order 8
    hex('edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f'), // non-canonical
  ];
  for (const b of weak) await assert.rejects(connect(emptyState(), { publicKey: jwk(b) }), code('BAD_KEY'));
  // a real key is still fine
  await assert.doesNotReject(connect(emptyState()));
});

test('labels must use ONE writing system: look-alike mixes are refused, single scripts are fine', async () => {
  for (const label of ['\u0421laude', 'Cl\u0430ude', 'g\u03BFogle', 'Pаypal']) {
    await assert.rejects(connect(emptyState(), { label }), code('INVALID'), label);
  }
  for (const label of ['Claude desktop 2', 'Café assistant', '\u041F\u043E\u043C\u043E\u0449\u043D\u0438\u043A', '\u03A6\u03AF\u03BB\u03BF\u03C2', '\u30A8\u30FC\u30B8\u30A7\u30F3\u30C8\u6A5F', 'Bot #7 (work)']) {
    await assert.doesNotReject(connect(emptyState(), { label }), label);
  }
});

test('an agent that calls the server directly can last at most 90 days; local-only agents can last longer', async () => {
  await assert.rejects(connect(emptyState(), { signatureAgent: 'https://agent.example', expiresAt: IN(100 * DAY) }), code('INVALID'));
  await assert.doesNotReject(connect(emptyState(), { signatureAgent: 'https://agent.example', expiresAt: IN(89 * DAY) }));
  await assert.doesNotReject(connect(emptyState(), { expiresAt: IN(300 * DAY) }));
});
