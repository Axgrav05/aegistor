import { test } from 'node:test';
import assert from 'node:assert/strict';
import { startOnboarding, unlockVault, availableMethods, onceBox, VaultError } from '../src/vault.js';
import { memStorage, mockCredentials, RK_SAMPLE_PASS } from './helpers.js';

const pk = (credentials) => ({ credentials, rpId: 'localhost', rpName: 'Aegistor', userName: 'owner', label: 'laptop' });
const mk = async (extra = {}) => {
  const st = memStorage();
  const save = async (r) => st.setItem('v', JSON.stringify(r));
  const ob = await startOnboarding({ userId: 'owner', deviceId: 'd1', save, ...extra });
  return { st, ob };
};
const finish = async (ob) => { const key = ob.recoveryKey.take(); const r = await ob.confirm(key); return { key, ...r }; };

test('onceBox hands the secret out exactly once', () => {
  const b = onceBox('secret');
  assert.equal(b.take(), 'secret');
  assert.equal(b.taken, true);
  assert.throws(() => b.take(), VaultError);
});

test('onboarding persists nothing until the recovery key is re-entered correctly', async () => {
  const { st, ob } = await mk();
  assert.equal(st.m.size, 0);
  const key = ob.recoveryKey.take();
  await assert.rejects(ob.confirm('AAAAAAAA-AAAAAAAA'), { code: 'CONFIRM_MISMATCH' });
  assert.equal(st.m.size, 0);
  const flipped = key.slice(0, -1) + (key.endsWith('0') ? '1' : '0');
  await assert.rejects(ob.confirm(flipped), { code: 'CONFIRM_MISMATCH' });
  assert.equal(st.m.size, 0);
  const { session } = await ob.confirm(key.toLowerCase().replaceAll('-', ' ')); // tolerant formatting
  assert.equal(st.m.size, 1);
  assert.equal(session.closed, false);
  await assert.rejects(ob.confirm(key), { code: 'NOT_CONFIRMED' }); // only once
});

test('abort closes the session and persists nothing', async () => {
  const { st, ob } = await mk();
  ob.abort();
  assert.equal(st.m.size, 0);
  await assert.rejects(ob.confirm(ob.recoveryKey.take()), { code: 'NOT_CONFIRMED' });
});

test('stored record holds no plaintext secrets', async () => {
  const { st, ob } = await mk({ passphrase: RK_SAMPLE_PASS });
  const { key } = await finish(ob);
  const raw = st.m.get('v');
  assert.ok(!raw.includes(key.replaceAll('-', '')));
  assert.ok(!raw.includes(RK_SAMPLE_PASS));
  assert.equal(availableMethods(JSON.parse(raw)).passphrase, true);
});

test('unlock with recovery key succeeds; wrong/typo key fails uniformly', async () => {
  const { st, ob } = await mk();
  const { key } = await finish(ob);
  const record = JSON.parse(st.m.get('v'));
  const { session, type } = await unlockVault({ record, recoveryKey: key });
  assert.equal(type, 'recovery');
  const env = await session.encryptState(new Uint8Array([1]), { rev: 1, version: 1 });
  assert.ok(env.ct);
  const other = (await startOnboarding({ userId: 'owner', deviceId: 'd1', save: async () => {} })).recoveryKey.take();
  await assert.rejects(unlockVault({ record, recoveryKey: other }), { code: 'UNLOCK_FAILED' });
  await assert.rejects(unlockVault({ record, recoveryKey: 'not a key' }), { code: 'UNLOCK_FAILED' });
});

test('unlock with passphrase; wrong passphrase fails; no passphrase configured fails', async () => {
  const { st, ob } = await mk({ passphrase: RK_SAMPLE_PASS });
  await finish(ob);
  const record = JSON.parse(st.m.get('v'));
  assert.equal((await unlockVault({ record, passphrase: RK_SAMPLE_PASS })).type, 'passphrase');
  await assert.rejects(unlockVault({ record, passphrase: 'a different passphrase!' }), { code: 'UNLOCK_FAILED' });
  const { st: st2, ob: ob2 } = await mk();
  await finish(ob2);
  await assert.rejects(unlockVault({ record: JSON.parse(st2.m.get('v')), passphrase: RK_SAMPLE_PASS }), { code: 'UNLOCK_FAILED' });
});

test('too-short passphrase rejected at onboarding', async () => {
  await assert.rejects(mk({ passphrase: 'short' }), { code: 'PASSPHRASE_TOO_SHORT' });
});

test('passkey enrollment (PRF at create) then unlock with passkey', async () => {
  const cr = mockCredentials();
  const { st, ob } = await mk({ passkey: pk(cr) });
  assert.equal(ob.passkey.enrolled, true);
  await finish(ob);
  const record = JSON.parse(st.m.get('v'));
  assert.equal(availableMethods(record).passkey, true);
  const { type } = await unlockVault({ record, passkey: { credentials: cr, rpId: 'localhost' } });
  assert.equal(type, 'passkey');
});

test('passkey enrollment where PRF needs a follow-up assertion', async () => {
  const cr = mockCredentials({ evalAtCreate: false });
  const { st, ob } = await mk({ passkey: pk(cr) });
  assert.equal(ob.passkey.enrolled, true);
  assert.equal(cr.calls.get, 1);
  await finish(ob);
  assert.equal((await unlockVault({ record: JSON.parse(st.m.get('v')), passkey: { credentials: cr, rpId: 'localhost' } })).type, 'passkey');
});

test('passkey without PRF support: onboarding still succeeds, reports not enrolled', async () => {
  const { st, ob } = await mk({ passkey: pk(mockCredentials({ prf: false })) });
  assert.deepEqual(ob.passkey, { enrolled: false, reason: 'prf_unsupported' });
  await finish(ob);
  assert.equal(availableMethods(JSON.parse(st.m.get('v'))).passkey, false);
});

test('cancelled passkey prompt: onboarding still succeeds with recovery key', async () => {
  const { ob } = await mk({ passkey: pk(mockCredentials({ failCreate: true })) });
  assert.equal(ob.passkey.enrolled, false);
  assert.equal(ob.passkey.reason, 'enroll_failed');
  await finish(ob);
});

test('unlock falls back from a failing passkey to the recovery key', async () => {
  const cr = mockCredentials();
  const { st, ob } = await mk({ passkey: pk(cr) });
  const { key } = await finish(ob);
  const record = JSON.parse(st.m.get('v'));
  const broken = { get: async () => { throw new Error('cancelled'); } };
  const r = await unlockVault({ record, passkey: { credentials: broken, rpId: 'localhost' }, recoveryKey: key });
  assert.equal(r.type, 'recovery');
});

test('unlock with no inputs is refused; a wrapping from another vault is not accepted (context binding)', async () => {
  const a = await mk(); const ka = (await finish(a.ob)).key;
  const b = await mk(); await finish(b.ob);
  const ra = JSON.parse(a.st.m.get('v')); const rb = JSON.parse(b.st.m.get('v'));
  await assert.rejects(unlockVault({ record: ra }), { code: 'NO_METHODS' });
  // splice A's recovery wrapping into a record claiming another device id
  await assert.rejects(unlockVault({ record: { ...ra, deviceId: 'other' }, recoveryKey: ka }), { code: 'UNLOCK_FAILED' });
  await assert.rejects(unlockVault({ record: { ...rb, recovery: { ...rb.recovery, wrapped: ra.recovery.wrapped } }, recoveryKey: ka }), { code: 'UNLOCK_FAILED' });
});
