import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createHmac, randomBytes } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
import { sha256, hmacSha256, sha256Hex, hmacSha256Hex, randomHex, byteLength, toHex } from '../src/hash.js';

test('sha256 matches node:crypto at every padding boundary and for large inputs', () => {
  for (const n of [0, 1, 2, 54, 55, 56, 57, 63, 64, 65, 119, 120, 127, 128, 129, 1000, 65536, 300001]) {
    const m = randomBytes(n);
    assert.equal(toHex(sha256(m)), createHash('sha256').update(m).digest('hex'), `len ${n}`);
  }
  assert.equal(sha256Hex('abc'), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  assert.equal(sha256Hex(''), 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
});

test('hmac-sha256 matches node:crypto for short, block-size and long keys, and RFC 4231 case 2', () => {
  for (const kn of [0, 1, 32, 63, 64, 65, 200]) {
    for (const mn of [0, 1, 55, 64, 500]) {
      const k = randomBytes(kn), m = randomBytes(mn);
      assert.equal(toHex(hmacSha256(k, m)), createHmac('sha256', k).update(m).digest('hex'), `key ${kn} msg ${mn}`);
    }
  }
  assert.equal(hmacSha256Hex('Jefe', 'what do ya want for nothing?'), '5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843');
});

test('unicode text is hashed as UTF-8, byteLength agrees with Buffer, random is random', () => {
  for (const s of ['', 'abc', 'café', '‮​', '\u{1F600}x', 'a'.repeat(1000)]) {
    assert.equal(sha256Hex(s), createHash('sha256').update(s, 'utf8').digest('hex'));
    assert.equal(byteLength(s), Buffer.byteLength(s));
  }
  assert.match(randomHex(16), /^[0-9a-f]{32}$/);
  assert.notEqual(randomHex(16), randomHex(16));
});

test('the bridge core imports nothing from node: (so it can run in the browser tab)', () => {
  for (const f of readdirSync(new URL('../src/', import.meta.url))) {
    if (!f.endsWith('.js')) continue;
    const src = readFileSync(new URL(`../src/${f}`, import.meta.url), 'utf8');
    assert.doesNotMatch(src, /from\s+['"]node:|require\(|\bBuffer\.|process\./, f);
  }
});
