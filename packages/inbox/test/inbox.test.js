import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateInboxKeyPair, inboxFingerprint, sealProposal, openProposal, looksSealed, MAX_AGE_MS, InboxError } from '../src/index.js';

const b64u = (u8) => Buffer.from(u8).toString('base64url');
async function agent() {
  const kp = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
  const jwk = await crypto.subtle.exportKey('jwk', kp.publicKey);
  const pub = { kty: 'OKP', crv: 'Ed25519', x: jwk.x };
  const keyid = b64u(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(JSON.stringify({ crv: 'Ed25519', kty: 'OKP', x: jwk.x }))));
  return { privateKey: kp.privateKey, keyid, pub };
}
const P = (o = {}) => ({ id: 'prop-00000001', tool: 'add_expense', args: { amount_cents: 1250, merchant: 'Cafe' }, ...o });

async function rig() {
  const inbox = await generateInboxKeyPair();
  const a = await agent();
  const resolveAgent = (k) => (k === a.keyid ? { publicKey: a.pub } : null);
  return { inbox, a, resolveAgent };
}

test('round trip: sealed by the agent, opened and verified by the owner', async () => {
  const { inbox, a, resolveAgent } = await rig();
  const sealed = await sealProposal({ recipientPublicJwk: inbox.publicJwk, proposal: P(), agent: a });
  assert.ok(looksSealed(sealed));
  assert.ok(!sealed.includes('Cafe') && !sealed.includes('1250'), 'plaintext must not appear in the sealed text');
  const r = await openProposal({ privateJwk: inbox.privateJwk, sealed, resolveAgent });
  assert.equal(r.ok, true);
  assert.deepEqual(r.proposal, P());
  assert.equal(r.keyid, a.keyid);
});

test('fresh ephemeral key and nonce every time', async () => {
  const { inbox, a } = await rig();
  const s1 = await sealProposal({ recipientPublicJwk: inbox.publicJwk, proposal: P(), agent: a, now: 1 });
  const s2 = await sealProposal({ recipientPublicJwk: inbox.publicJwk, proposal: P(), agent: a, now: 1 });
  assert.notEqual(s1, s2);
  assert.notEqual(JSON.parse(s1).epk, JSON.parse(s2).epk);
});

test('another inbox key cannot open it', async () => {
  const { inbox, a, resolveAgent } = await rig();
  const other = await generateInboxKeyPair();
  const sealed = await sealProposal({ recipientPublicJwk: inbox.publicJwk, proposal: P(), agent: a });
  assert.deepEqual(await openProposal({ privateJwk: other.privateJwk, sealed, resolveAgent }), { ok: false, reason: 'wrong_recipient' });
});

test('anyone can seal to the public key, but attribution needs the agent signature: unknown and forged agents are rejected', async () => {
  const { inbox, a, resolveAgent } = await rig();
  const mallory = await agent();
  const s1 = await sealProposal({ recipientPublicJwk: inbox.publicJwk, proposal: P(), agent: mallory });
  assert.deepEqual(await openProposal({ privateJwk: inbox.privateJwk, sealed: s1, resolveAgent }), { ok: false, reason: 'unknown_agent' });
  // mallory signs but claims the real agent's key id
  const s2 = await sealProposal({ recipientPublicJwk: inbox.publicJwk, proposal: P(), agent: { privateKey: mallory.privateKey, keyid: a.keyid } });
  assert.deepEqual(await openProposal({ privateJwk: inbox.privateJwk, sealed: s2, resolveAgent }), { ok: false, reason: 'bad_signature' });
});

test('a revoked or expired agent is simply not resolved, so its proposals are refused', async () => {
  const { inbox, a } = await rig();
  const sealed = await sealProposal({ recipientPublicJwk: inbox.publicJwk, proposal: P(), agent: a });
  assert.deepEqual(await openProposal({ privateJwk: inbox.privateJwk, sealed, resolveAgent: () => null }), { ok: false, reason: 'unknown_agent' });
});

test('tampering with any sealed field is detected', async () => {
  const { inbox, a, resolveAgent } = await rig();
  const sealed = JSON.parse(await sealProposal({ recipientPublicJwk: inbox.publicJwk, proposal: P(), agent: a }));
  const flip = (s) => (s[0] === 'A' ? 'B' : 'A') + s.slice(1);
  for (const f of ['iv', 'ct']) {
    const t = { ...sealed, [f]: flip(sealed[f]) };
    const r = await openProposal({ privateJwk: inbox.privateJwk, sealed: JSON.stringify(t), resolveAgent });
    assert.equal(r.ok, false, f);
  }
  const other = await generateInboxKeyPair();
  const t = { ...sealed, epk: other.publicJwk.x + '.' + other.publicJwk.y };
  assert.equal((await openProposal({ privateJwk: inbox.privateJwk, sealed: JSON.stringify(t), resolveAgent })).ok, false);
});

test('stale and future timestamps are refused; the proposal id is returned so the caller can dedupe replays', async () => {
  const { inbox, a, resolveAgent } = await rig();
  const now = 1_800_000_000_000;
  const old = await sealProposal({ recipientPublicJwk: inbox.publicJwk, proposal: P(), agent: a, now: now - MAX_AGE_MS - 1 });
  const fut = await sealProposal({ recipientPublicJwk: inbox.publicJwk, proposal: P(), agent: a, now: now + 10 * 60 * 1000 });
  assert.deepEqual(await openProposal({ privateJwk: inbox.privateJwk, sealed: old, resolveAgent, now }), { ok: false, reason: 'stale_or_future' });
  assert.deepEqual(await openProposal({ privateJwk: inbox.privateJwk, sealed: fut, resolveAgent, now }), { ok: false, reason: 'stale_or_future' });
  const ok = await sealProposal({ recipientPublicJwk: inbox.publicJwk, proposal: P(), agent: a, now });
  assert.equal((await openProposal({ privateJwk: inbox.privateJwk, sealed: ok, resolveAgent, now })).proposal.id, 'prop-00000001');
});

test('only add_expense is allowed through the inbox; bad ids and extra fields are refused at seal time', async () => {
  const { inbox, a } = await rig();
  for (const p of [P({ tool: 'delete_expense' }), P({ tool: 'export_all' }), P({ id: 'x' }), P({ args: [] }), { ...P(), extra: 1 }]) {
    await assert.rejects(() => sealProposal({ recipientPublicJwk: inbox.publicJwk, proposal: p, agent: a }), InboxError);
  }
});

test('size limit enforced; hostile input to open never throws', async () => {
  const { inbox, a, resolveAgent } = await rig();
  await assert.rejects(() => sealProposal({ recipientPublicJwk: inbox.publicJwk, proposal: P({ args: { n: 'x'.repeat(7000) } }), agent: a }), { code: 'TOO_LARGE' });
  for (const junk of ['', 'null', '{}', '[]', 'x'.repeat(9000), '{"v":1}', undefined, 5]) {
    assert.equal((await openProposal({ privateJwk: inbox.privateJwk, sealed: junk, resolveAgent })).ok, false);
  }
});

test('recipient key validation: private material or wrong curve is refused; fingerprint is stable', async () => {
  const { inbox, a } = await rig();
  await assert.rejects(() => sealProposal({ recipientPublicJwk: { ...inbox.publicJwk, d: 'x' }, proposal: P(), agent: a }), { code: 'BAD_KEY' });
  await assert.rejects(() => sealProposal({ recipientPublicJwk: { ...inbox.publicJwk, crv: 'P-384' }, proposal: P(), agent: a }), { code: 'BAD_KEY' });
  assert.equal(await inboxFingerprint(inbox.publicJwk), inbox.fingerprint);
});
