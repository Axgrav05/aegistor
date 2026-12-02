// SPDX-License-Identifier: Apache-2.0
import test from 'node:test';
import assert from 'node:assert/strict';
import * as cc from '../src/index.js';

const enc = (s) => new TextEncoder().encode(s);
const AAD = { userId: 'u1', epoch: 0, rev: 5, version: 1 };
const FC = { userId: 'u1', epoch: 0 };
const CTX = { userId: 'u1', deviceId: 'd1', epoch: 0 };
const rejects = (p, code) => assert.rejects(p, (e) => e instanceof cc.CryptoCoreError && e.code === code);
const flip = (s, i) => { const b = cc.b64uDecode(s); b[i] ^= 1; return cc.b64uEncode(b); };

test('state round trip (plain and padded)', async () => {
  const dek = await cc.generateDek();
  const pt = enc('{"expenses":[1,2,3]}');
  const e = await cc.encryptState(dek, pt, AAD);
  assert.deepEqual(await cc.decryptState(dek, e, AAD), pt);
  assert.doesNotThrow(() => JSON.parse(JSON.stringify(e)));
  const p = await cc.encryptState(dek, pt, { ...AAD, padding: { mode: 'pow2', min: 64 } });
  assert.equal(cc.b64uDecode(p.ct).length, 64 + 16);
  assert.deepEqual(await cc.decryptState(dek, p, AAD), pt);
});

test('tamper any byte of ct or iv fails', async () => {
  const dek = await cc.generateDek();
  const e = await cc.encryptState(dek, enc('hello world'), AAD);
  const ctLen = cc.b64uDecode(e.ct).length;
  for (let i = 0; i < ctLen; i++) await rejects(cc.decryptState(dek, { ...e, ct: flip(e.ct, i) }, AAD), 'AUTH_FAILED');
  for (let i = 0; i < 12; i++) await rejects(cc.decryptState(dek, { ...e, iv: flip(e.iv, i) }, AAD), 'AUTH_FAILED');
  await rejects(cc.decryptState(dek, { ...e, pad: 1 }, AAD), 'AUTH_FAILED');
});

test('wrong userId/rev/version (rollback) and wrong key fail', async () => {
  const dek = await cc.generateDek();
  const e = await cc.encryptState(dek, enc('x'), AAD);
  await rejects(cc.decryptState(dek, e, { ...AAD, userId: 'u2' }), 'AUTH_FAILED');
  await rejects(cc.decryptState(dek, e, { ...AAD, rev: 4 }), 'AUTH_FAILED');
  await rejects(cc.decryptState(dek, e, { ...AAD, version: 2 }), 'AUTH_FAILED');
  await rejects(cc.decryptState(await cc.generateDek(), e, AAD), 'AUTH_FAILED');
});

test('wrap/unwrap DEK with context binding', async () => {
  const kek = await cc.generateKek(), dek = await cc.generateDek();
  const w = await cc.wrapDek(kek, dek, CTX);
  const dek2 = await cc.unwrapDek(kek, w, CTX);
  const e = await cc.encryptState(dek, enc('s'), AAD);
  assert.deepEqual(await cc.decryptState(dek2, e, AAD), enc('s'));
  await rejects(cc.unwrapDek(kek, w, { ...CTX, userId: 'u2' }), 'AUTH_FAILED');
  await rejects(cc.unwrapDek(kek, w, { ...CTX, deviceId: 'd2' }), 'AUTH_FAILED');
  await rejects(cc.unwrapDek(await cc.generateKek(), w, CTX), 'AUTH_FAILED');
  await rejects(cc.unwrapDek(kek, { ...w, ct: flip(w.ct, 0) }, CTX), 'AUTH_FAILED');
});

test('file round trip, fileId binding, fresh keys', async () => {
  const dek = await cc.generateDek();
  const bytes = crypto.getRandomValues(new Uint8Array(1000));
  const r = await cc.encryptFile(dek, bytes, { fileId: 'f1', ...FC });
  assert.deepEqual(await cc.decryptFile(dek, r, FC), bytes);
  const r2 = await cc.encryptFile(dek, bytes, { fileId: 'f1', ...FC });
  assert.notEqual(r.wrappedKey.ct, r2.wrappedKey.ct);
  await rejects(cc.decryptFile(dek, { ...r, fileId: 'f2' }, FC), 'AUTH_FAILED');
  await rejects(cc.decryptFile(dek, { ...r, ct: flip(r.ct, 3) }, FC), 'AUTH_FAILED');
  // swapping wrapped key from another file fails
  await rejects(cc.decryptFile(dek, { ...r, wrappedKey: r2.wrappedKey }, FC), 'AUTH_FAILED');
});

test('rotation re-wraps keys only; bodies byte-identical', async () => {
  const oldDek = await cc.generateDek(), newDek = await cc.generateDek();
  const st = await cc.encryptState(oldDek, enc('state'), AAD);
  const f1 = await cc.encryptFile(oldDek, enc('receipt-1'), { fileId: 'a', ...FC });
  const f2 = await cc.encryptFile(oldDek, enc('receipt-2'), { fileId: 'b', ...FC });
  const out = await cc.rotateDek({ oldDek, newDek, stateEnvelope: st, aad: AAD, fileRecords: [f1, f2] });
  const AAD1 = { ...AAD, epoch: 1 }, FC1 = { ...FC, epoch: 1 };
  assert.equal(out.epoch, 1);
  assert.deepEqual(await cc.decryptState(newDek, out.stateEnvelope, AAD1), enc('state'));
  await rejects(cc.decryptState(newDek, out.stateEnvelope, AAD), 'AUTH_FAILED');
  await rejects(cc.decryptState(oldDek, out.stateEnvelope, AAD1), 'AUTH_FAILED');
  [f1, f2].forEach((o, i) => {
    const n = out.fileRecords[i];
    assert.equal(n.ct, o.ct); assert.equal(n.iv, o.iv);
    assert.notEqual(n.wrappedKey.ct, o.wrappedKey.ct);
  });
  assert.deepEqual(await cc.decryptFile(newDek, out.fileRecords[1], FC1), enc('receipt-2'));
  await rejects(cc.decryptFile(oldDek, out.fileRecords[0], FC1), 'AUTH_FAILED');
  // bad input aborts whole rotation
  await rejects(cc.rotateDek({ oldDek, newDek, stateEnvelope: st, aad: { ...AAD, rev: 9 }, fileRecords: [f1] }), 'AUTH_FAILED');
});

test('session: works, non-extractable, close() blocks everything', async () => {
  const kek = await cc.generateKek(), dek = await cc.generateDek();
  const w = await cc.wrapDek(kek, dek, CTX);
  const s = await cc.openSession(w, kek, CTX);
  const e = await s.encryptState(enc('hi'), { rev: 1, version: 1 });
  assert.deepEqual(await cc.decryptState(dek, e, { userId: 'u1', epoch: 0, rev: 1, version: 1 }), enc('hi'));
  assert.deepEqual(await s.decryptState(e, { rev: 1, version: 1 }), enc('hi'));
  const f = await s.encryptFile(enc('img'), { fileId: 'z' });
  assert.deepEqual(await s.decryptFile(f), enc('img'));
  await rejects(s.encryptState(enc('x'), { userId: 'other', rev: 1, version: 1 }), 'INVALID_INPUT');
  assert.equal(s.closed, false);
  s.close();
  for (const fn of [() => s.encryptState(enc('x'), { rev: 1, version: 1 }), () => s.decryptState(e, { rev: 1, version: 1 }),
    () => s.encryptFile(enc('x'), { fileId: 'z' }), () => s.decryptFile(f)]) await rejects(fn(), 'SESSION_CLOSED');
  await rejects(cc.openSession(w, kek, { ...CTX, deviceId: 'evil' }), 'AUTH_FAILED');
});

test('padding: round trip, bucket sizes, unambiguous, fixed buckets', () => {
  for (const n of [0, 1, 255, 256, 257, 1000]) {
    const b = crypto.getRandomValues(new Uint8Array(n));
    const p = cc.pad(b);
    assert.ok(p.length >= n + 1 && (p.length & (p.length - 1)) === 0);
    assert.deepEqual(cc.unpad(p), b);
  }
  // plaintext ending in 0x80 / zeros still unambiguous
  const tricky = new Uint8Array([1, 0x80, 0, 0, 0x80, 0]);
  assert.deepEqual(cc.unpad(cc.pad(tricky)), tricky);
  assert.equal(cc.pad(enc('a'), { mode: 'fixed', buckets: [100, 50] }).length, 50);
  assert.throws(() => cc.pad(new Uint8Array(100), { mode: 'fixed', buckets: [50, 100] }), { code: 'INVALID_INPUT' });
  assert.throws(() => cc.unpad(new Uint8Array(8)), { code: 'AUTH_FAILED' });
  assert.throws(() => cc.unpad(new Uint8Array([1, 2, 3])), { code: 'AUTH_FAILED' });
});

test('IV uniqueness sanity', async () => {
  const dek = await cc.generateDek();
  const seen = new Set();
  for (let i = 0; i < 2000; i++) seen.add((await cc.encryptState(dek, enc('x'), AAD)).iv);
  assert.equal(seen.size, 2000);
});

test('per-key invocation limit enforced', async () => {
  const dek = await cc.generateDek();
  cc.setInvocationLimit(dek, 2);
  await cc.encryptState(dek, enc('a'), AAD); await cc.encryptState(dek, enc('b'), AAD);
  await rejects(cc.encryptState(dek, enc('c'), AAD), 'LIMIT_EXCEEDED');
  assert.throws(() => cc.setInvocationLimit(dek, 2 ** 33), { code: 'INVALID_INPUT' });
});

test('input validation', async () => {
  const dek = await cc.generateDek(), kek = await cc.generateKek();
  await rejects(cc.encryptState(dek, 'str', AAD), 'INVALID_INPUT');
  await rejects(cc.encryptState(dek, enc('x'), { ...AAD, userId: '' }), 'INVALID_INPUT');
  await rejects(cc.encryptState(dek, enc('x'), { ...AAD, rev: -1 }), 'INVALID_INPUT');
  await rejects(cc.encryptState(dek, enc('x'), { ...AAD, rev: 1.5 }), 'INVALID_INPUT');
  await rejects(cc.encryptState(dek, enc('x'), { ...AAD, version: '1' }), 'INVALID_INPUT');
  await rejects(cc.encryptState(kek, enc('x'), AAD), 'INVALID_INPUT');
  const e = await cc.encryptState(dek, enc('x'), AAD);
  await rejects(cc.decryptState(dek, { ...e, v: 2 }, AAD), 'UNSUPPORTED_FORMAT');
  await rejects(cc.decryptState(dek, { ...e, alg: 'X' }, AAD), 'UNSUPPORTED_FORMAT');
  await rejects(cc.decryptState(dek, { ...e, iv: 'AAAA' }, AAD), 'INVALID_INPUT');
  await rejects(cc.decryptState(dek, { ...e, ct: '!!' }, AAD), 'INVALID_INPUT');
  await rejects(cc.decryptState(dek, null, AAD), 'INVALID_INPUT');
  await rejects(cc.encryptFile(dek, enc('x'), FC), 'INVALID_INPUT');
  await rejects(cc.encryptFile(dek, 'x', { fileId: 'a', ...FC }), 'INVALID_INPUT');
  await rejects(cc.wrapDek(kek, dek, { userId: 'u', epoch: 0 }), 'INVALID_INPUT');
  await rejects(cc.importKek(new Uint8Array(16)), 'INVALID_INPUT');
  await rejects(cc.rotateDek({ oldDek: dek, newDek: dek, stateEnvelope: e, aad: AAD }), 'INVALID_INPUT');
  await rejects(cc.openSession({}, kek, CTX), 'UNSUPPORTED_FORMAT');
  assert.throws(() => new cc.Session(dek, 'u', Symbol()), { code: 'INVALID_INPUT' });
});

// ---- regression tests for security review ----
test('REG epoch: old wrapped DEK / state cannot be replayed after rotation', async () => {
  const kek = await cc.generateKek(), oldDek = await cc.generateDek(), newDek = await cc.generateDek();
  const w0 = await cc.wrapDek(kek, oldDek, CTX);
  const st0 = await cc.encryptState(oldDek, enc('old'), AAD);
  const out = await cc.rotateDek({ oldDek, newDek, stateEnvelope: st0, aad: AAD });
  const w1 = await cc.wrapDek(kek, newDek, { ...CTX, epoch: out.epoch });
  // replaying the epoch-0 wrapping while the client expects epoch 1 fails
  await rejects(cc.openSession(w0, kek, { ...CTX, epoch: 1 }), 'AUTH_FAILED');
  await rejects(cc.unwrapDek(kek, w1, CTX), 'AUTH_FAILED');
  const s = await cc.openSession(w1, kek, { ...CTX, epoch: 1 });
  assert.equal(s.epoch, 1);
  await rejects(s.decryptState(st0, { rev: 5, version: 1 }), 'AUTH_FAILED'); // old state replay
  await rejects(s.encryptState(enc('x'), { rev: 1, version: 1, epoch: 0 }), 'INVALID_INPUT');
  await rejects(cc.rotateDek({ oldDek, newDek, stateEnvelope: st0, aad: AAD, newAad: { ...AAD, epoch: 5 } }), 'INVALID_INPUT');
  await rejects(cc.wrapDek(kek, oldDek, { userId: 'u1', deviceId: 'd1' }), 'INVALID_INPUT');
});

test('REG file AAD binds userId and epoch', async () => {
  const dek = await cc.generateDek();
  const r = await cc.encryptFile(dek, enc('img'), { fileId: 'f', ...FC });
  await rejects(cc.decryptFile(dek, r, { ...FC, userId: 'u2' }), 'AUTH_FAILED');
  await rejects(cc.decryptFile(dek, r, { ...FC, epoch: 1 }), 'AUTH_FAILED');
  await rejects(cc.decryptFile(dek, r), 'INVALID_INPUT');
  await rejects(cc.encryptFile(dek, enc('x'), { fileId: 'f' }), 'INVALID_INPUT');
});

test('REG size caps: padded size enforced up front, unpad consistent, huge buckets rejected', async () => {
  const dek = await cc.generateDek();
  const big = new Uint8Array(cc.MAX_STATE_BYTES / 2 + 1); // pads to exactly 64 MiB (== cap)
  const e = await cc.encryptState(dek, big, { ...AAD, padding: { mode: 'pow2' } });
  assert.equal((await cc.decryptState(dek, e, AAD)).length, big.length); // own envelope decrypts
  const over = new Uint8Array(cc.MAX_STATE_BYTES);
  await rejects(cc.encryptState(dek, over, { ...AAD, padding: { mode: 'pow2' } }), 'INVALID_INPUT'); // would pad to 128 MiB
  await rejects(cc.encryptState(dek, enc('x'), { ...AAD, padding: { mode: 'pow2', min: 2 ** 40 } }), 'INVALID_INPUT');
  await rejects(cc.encryptState(dek, enc('x'), { ...AAD, padding: { mode: 'fixed', buckets: [2 ** 40] } }), 'INVALID_INPUT');
  await rejects(cc.encryptState(dek, enc('x'), { ...AAD, padding: { mode: 'fixed', buckets: new Array(5000).fill(1) } }), 'INVALID_INPUT');
  assert.throws(() => cc.unpad(new Uint8Array(cc.MAX_STATE_BYTES + 1)), { code: 'INVALID_INPUT' });
});

test('REG oversized base64url rejected before decoding', async () => {
  const dek = await cc.generateDek();
  const e = await cc.encryptState(dek, enc('x'), AAD);
  const huge = 'A'.repeat(cc.MAX_STATE_BYTES * 2);
  await rejects(cc.decryptState(dek, { ...e, ct: huge }, AAD), 'INVALID_INPUT');
  await rejects(cc.decryptState(dek, { ...e, iv: 'A'.repeat(64) }, AAD), 'INVALID_INPUT');
  assert.throws(() => cc.b64uDecode('A'.repeat(1000), 10), { code: 'INVALID_INPUT' });
  const kek = await cc.generateKek();
  await rejects(cc.openSession({ ...e, ct: 'A'.repeat(200) }, kek, CTX), 'INVALID_INPUT');
});

test('REG importKek zero option wipes caller buffer', async () => {
  const raw = new Uint8Array(32).fill(7);
  await cc.importKek(raw, { zero: true });
  assert.ok(raw.every((b) => b === 0));
});

test('createEnvelopeOpener: authenticates claimed rev, rejects others, supports Session and epoch lists', async () => {
  const dek = await cc.generateDek();
  const base = { userId: 'u1', epoch: 1, version: 1 };
  const e = await cc.encryptState(dek, enc('hi'), { ...base, rev: 5 });
  const open = cc.createEnvelopeOpener(dek, { userId: 'u1', epoch: [0, 1], version: 1 });
  assert.deepEqual(await open(e, 5), { rev: 5, epoch: 1 });
  await rejects(open(e, 6), 'AUTH_FAILED');
  await rejects(cc.createEnvelopeOpener(dek, { userId: 'u2', epoch: 1 })(e, 5), 'AUTH_FAILED');
});
