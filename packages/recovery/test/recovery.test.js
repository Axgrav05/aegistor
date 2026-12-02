// SPDX-License-Identifier: Apache-2.0
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  generateRecoveryKey, parseRecoveryKey, encodeRecoveryKey, kekFromRecoveryKey,
  kekFromPassphrase, registerKdf, renderRecoverySheet, RecoveryError,
} from '../src/index.js';

const code = (p) => p.then(() => assert.fail('should throw'), (e) => { assert.ok(e instanceof RecoveryError); return e.code; });

test('round trip and format', async () => {
  const { bytes, text } = await generateRecoveryKey();
  assert.match(text, /^([0-9A-HJKMNP-TV-Z]{8}-){6}[0-9A-HJKMNP-TV-Z]{8}$/);
  assert.deepEqual(await parseRecoveryKey(text), bytes);
});

test('tolerates case, spaces, hyphens, confusables', async () => {
  const bytes = new Uint8Array(32).fill(0x11);
  const text = await encodeRecoveryKey(bytes);
  const messy = text.toLowerCase().replace(/-/g, '  ').replace(/0/g, 'o').replace(/1/g, (_, i) => (i % 2 ? 'l' : 'I'));
  assert.deepEqual(await parseRecoveryKey(messy), bytes);
});

test('typo detected', async () => {
  const { text } = await generateRecoveryKey();
  const i = 3;
  const alt = text[i] === '2' ? '3' : '2';
  assert.equal(await code(parseRecoveryKey(text.slice(0, i) + alt + text.slice(i + 1))), 'BAD_CHECKSUM');
});

test('wrong checksum, length, char', async () => {
  const { text } = await generateRecoveryKey();
  const last = text.at(-1) === '2' ? '3' : '2';
  assert.equal(await code(parseRecoveryKey(text.slice(0, -1) + last)), 'BAD_CHECKSUM');
  assert.equal(await code(parseRecoveryKey(text.slice(0, -2))), 'BAD_LENGTH');
  assert.equal(await code(parseRecoveryKey(text.slice(0, -1) + 'U')), 'BAD_CHARACTER');
  assert.equal(await code(parseRecoveryKey(5)), 'INVALID_INPUT');
});

test('KEK deterministic, salt/info separate', async () => {
  const k = new Uint8Array(32).fill(7);
  const a = await kekFromRecoveryKey(k, { salt: new Uint8Array(16) });
  assert.equal(a.length, 32);
  assert.deepEqual(a, await kekFromRecoveryKey(k, { salt: new Uint8Array(16) }));
  assert.notDeepEqual(a, await kekFromRecoveryKey(k, { salt: new Uint8Array(16).fill(1) }));
  assert.notDeepEqual(a, await kekFromRecoveryKey(k, { salt: new Uint8Array(16), info: 'x' }));
  assert.notDeepEqual(a, k);
  await assert.rejects(kekFromRecoveryKey(new Uint8Array(5)), RecoveryError);
});

test('passphrase: deterministic with stored params, salts differ, policy', async () => {
  const a = await kekFromPassphrase('correct horse battery');
  assert.equal(a.params.kdf, 'pbkdf2-sha256');
  assert.ok(a.params.iterations >= 600000);
  assert.equal(typeof a.params.salt, 'string'); // JSON-safe (base64url)
  assert.equal(a.params.salt.length, 22);
  const again = await kekFromPassphrase('correct horse battery', a.params);
  assert.deepEqual(again.kek, a.kek);
  const other = await kekFromPassphrase('correct horse battery');
  assert.notDeepEqual(other.kek, a.kek);
  const wrong = await kekFromPassphrase('correct horse batterz', a.params);
  assert.notDeepEqual(wrong.kek, a.kek);
  assert.equal(await code(kekFromPassphrase('short')), 'PASSPHRASE_TOO_SHORT');
  await assert.rejects(kekFromPassphrase('abc', undefined, { policy: () => { throw new RecoveryError('PASSPHRASE_TOO_SHORT', 'x'); } }));
  assert.ok(await kekFromPassphrase('abc', undefined, { policy: () => {} }));
});

test('weak params and unknown kdf rejected; custom kdf pluggable', async () => {
  const p = (await kekFromPassphrase('correct horse battery')).params;
  assert.equal(await code(kekFromPassphrase('correct horse battery', { ...p, iterations: 1000 })), 'WEAK_KDF_PARAMS');
  assert.equal(await code(kekFromPassphrase('correct horse battery', { ...p, kdf: 'nope' })), 'UNKNOWN_KDF');
  registerKdf('fake', {
    defaultParams: () => ({ kdf: 'fake', salt: new Uint8Array(16) }),
    validateParams() {},
    derive: async () => new Uint8Array(32).fill(9),
  });
  const r = await kekFromPassphrase('whatever long enough', undefined, { kdf: 'fake' });
  assert.equal(r.params.kdf, 'fake');
});

test('recovery sheet', async () => {
  const { text } = await generateRecoveryKey();
  const sheet = renderRecoverySheet(text, { createdAt: new Date('2026-01-02T00:00:00Z') });
  assert.ok(sheet.includes('2026-01-02'));
  assert.ok(sheet.includes(text.split('-')[0]));
  assert.match(sheet, /WARNINGS/);
});

// ---- regression tests for security review ----
test('REG params: iteration and salt upper caps', async () => {
  const p = (await kekFromPassphrase('correct horse battery')).params;
  assert.equal(await code(kekFromPassphrase('correct horse battery', { ...p, iterations: 10_000_001 })), 'WEAK_KDF_PARAMS');
  assert.equal(await code(kekFromPassphrase('correct horse battery', { ...p, iterations: 2 ** 31 })), 'WEAK_KDF_PARAMS');
  const longSalt = Buffer.alloc(65, 1).toString('base64url');
  assert.equal(await code(kekFromPassphrase('correct horse battery', { ...p, salt: longSalt })), 'WEAK_KDF_PARAMS');
  const okSalt = Buffer.alloc(64, 1).toString('base64url');
  assert.ok(await kekFromPassphrase('correct horse battery', { ...p, salt: okSalt }));
});

test('REG params survive JSON round trip; Uint8Array salt still accepted; bad salt strings rejected', async () => {
  const a = await kekFromPassphrase('correct horse battery');
  const stored = JSON.parse(JSON.stringify(a.params));
  const again = await kekFromPassphrase('correct horse battery', stored);
  assert.deepEqual(again.kek, a.kek);
  assert.deepEqual(again.params, a.params);
  const raw = { ...a.params, salt: new Uint8Array(Buffer.from(a.params.salt, 'base64url')) };
  assert.deepEqual((await kekFromPassphrase('correct horse battery', raw)).kek, a.kek);
  assert.equal(await code(kekFromPassphrase('correct horse battery', { ...a.params, salt: '!!!' })), 'INVALID_INPUT');
  assert.equal(await code(kekFromPassphrase('correct horse battery', { ...a.params, salt: 'A'.repeat(10000) })), 'INVALID_INPUT');
});

test('REG passphrase length: NFKC then grapheme clusters; combining marks do not count', async () => {
  assert.equal(await code(kekFromPassphrase('\u0301'.repeat(12))), 'PASSPHRASE_TOO_SHORT');
  assert.equal(await code(kekFromPassphrase('a' + '\u0301'.repeat(30))), 'PASSPHRASE_TOO_SHORT');
  // 12 fullwidth chars NFKC-normalise to 12 ascii: ok; 11 base chars with many marks: still short
  assert.ok(await kekFromPassphrase('\uff41'.repeat(12)));
  assert.equal(await code(kekFromPassphrase('abcdefghijk\u0301\u0302\u0303')), 'PASSPHRASE_TOO_SHORT');
  assert.ok(await kekFromPassphrase('abcdefghijkl'));
});

test('REG info empty string differs from no info', async () => {
  const k = new Uint8Array(32).fill(3);
  assert.notDeepEqual(await kekFromRecoveryKey(k), await kekFromRecoveryKey(k, { info: '' }));
  assert.deepEqual(await kekFromRecoveryKey(k, { info: 'x' }), await kekFromRecoveryKey(k, { info: 'x' }));
});

test('REG parseRecoveryKey still correct after buffer hygiene', async () => {
  const { bytes, text } = await generateRecoveryKey();
  const a = await parseRecoveryKey(text), b = await parseRecoveryKey(text);
  assert.deepEqual(a, bytes);
  a.fill(0);
  assert.deepEqual(b, bytes); // returned buffers are independent
});
