// SPDX-License-Identifier: Apache-2.0
// Strict Ed25519 public key validation. Synthetic keys only.
import test from 'node:test';
import assert from 'node:assert/strict';
import { validateEd25519PublicKey, _internals } from '../src/key.js';

const b64u = (u8) => Buffer.from(u8).toString('base64url');
const hex = (h) => Uint8Array.from(Buffer.from(h, 'hex'));
const reason = (k) => { const r = validateEd25519PublicKey(k); return r.ok ? 'ok' : r.reason; };

async function realKey() {
  const { publicKey } = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
  return new Uint8Array(await crypto.subtle.exportKey('raw', publicKey));
}

test('every real WebCrypto-generated Ed25519 public key is accepted (as bytes and as base64url)', async () => {
  for (let i = 0; i < 40; i++) {
    const k = await realKey();
    assert.equal(reason(k), 'ok');
    assert.equal(reason(b64u(k)), 'ok');
  }
});

test('decode/encode round-trips real keys, so the arithmetic matches real data', async () => {
  for (let i = 0; i < 10; i++) {
    const k = await realKey();
    const p = _internals.decode(k);
    assert.ok(p);
    assert.deepEqual(_internals.encode(p), k);
  }
});

test('small-order points are rejected: identity, order 2, order 4, order 8', () => {
  const smallOrder = [
    '0100000000000000000000000000000000000000000000000000000000000000', // identity
    'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f', // y = -1, order 2
    '0000000000000000000000000000000000000000000000000000000000000000', // y = 0, order 4
    '0000000000000000000000000000000000000000000000000000000000000080', // y = 0, other sign
    'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a', // order 8
    '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05', // order 8
  ];
  for (const h of smallOrder) assert.equal(reason(hex(h)), 'small-order', h);
});

test('non-canonical and non-curve encodings are rejected', () => {
  const noncanon = [
    'ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff', // y >= p
    'edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f', // y = p
    'eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f', // y = p + 1
  ];
  for (const h of noncanon) assert.equal(reason(hex(h)), 'non-canonical-or-not-on-curve', h);
  // x = 0 with the sign bit set is not a valid encoding
  assert.equal(reason(hex('0100000000000000000000000000000000000000000000000000000000000080')), 'non-canonical-or-not-on-curve');
});

test('a real key plus a small torsion component is rejected (mixed order, not in the prime-order subgroup)', async () => {
  const torsion = _internals.decode(hex('c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a'));
  assert.ok(torsion);
  for (let i = 0; i < 5; i++) {
    const p = _internals.decode(await realKey());
    const mixed = _internals.encode(_internals.add(p, torsion));
    assert.equal(reason(mixed), 'not-prime-order');
  }
});

test('random 32-byte strings are overwhelmingly rejected (half are not points, most others have torsion)', () => {
  let ok = 0;
  for (let i = 0; i < 200; i++) if (validateEd25519PublicKey(crypto.getRandomValues(new Uint8Array(32))).ok) ok++;
  assert.ok(ok < 40, `accepted ${ok}/200 random strings`);
});

test('format errors', () => {
  for (const bad of [undefined, null, 5, {}, [], '', 'short', 'A'.repeat(42), 'A'.repeat(44), 'A'.repeat(42) + '!', new Uint8Array(31), new Uint8Array(33)]) {
    assert.equal(reason(bad), 'format', String(bad));
  }
  assert.equal(reason('AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB'), 'format', 'non-canonical base64url (stray low bits)');
});

test('fast enough to run on every connect (well under a second)', async () => {
  const k = await realKey();
  const t0 = performance.now();
  for (let i = 0; i < 10; i++) validateEd25519PublicKey(k);
  assert.ok((performance.now() - t0) / 10 < 100, 'average over 100ms per key');
});
