// SPDX-License-Identifier: Apache-2.0
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  buildCreateOptions, buildGetOptions, detectPrfSupport, deriveKekFromPrf, enrollPasskey,
  createEnrollmentState, makeEnrollment, addEnrollment, removeEnrollment, revokeEnrollment,
  activeCredentials, unlock, passkeyMethod, PasskeyError, UnlockError, toB64u, fromB64u,
} from '../src/index.js';

/** Mock authenticator. mode: 'create' (PRF at create+get) | 'get-only' | 'none'. */
function mockCreds(mode = 'create') {
  const keys = new Map(); // b64u id -> secret
  let n = 0;
  const prfOut = async (secret, salt) =>
    new Uint8Array(await crypto.subtle.sign('HMAC', await crypto.subtle.importKey('raw', secret, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']), salt));
  return {
    keys,
    async create(opts) {
      const pk = opts.publicKey;
      assert.equal(pk.authenticatorSelection.userVerification, 'required');
      const id = new Uint8Array(16).fill(++n);
      const secret = crypto.getRandomValues(new Uint8Array(32));
      keys.set(toB64u(id), secret);
      const prf = mode === 'none' ? undefined : { enabled: true };
      if (mode === 'create') prf.results = { first: (await prfOut(secret, pk.extensions.prf.eval.first)).buffer };
      return {
        rawId: id.buffer,
        response: { getTransports: () => ['usb'] },
        getClientExtensionResults: () => (prf ? { prf } : {}),
      };
    },
    async get(opts) {
      const pk = opts.publicKey;
      const allowed = pk.allowCredentials.find((c) => keys.has(toB64u(c.id)));
      if (!allowed) throw new Error('NotAllowedError');
      const secret = keys.get(toB64u(allowed.id));
      return {
        rawId: allowed.id.buffer.slice(allowed.id.byteOffset, allowed.id.byteOffset + allowed.id.byteLength),
        getClientExtensionResults: () => (mode === 'none' ? {} : { prf: { results: { first: undefined } } }),
        _prf: prfOut(secret, pk.extensions.prf.eval.first),
      };
    },
  };
}
// make get() results carry resolved PRF
function wrap(c, mode) {
  const g = c.get.bind(c);
  c.get = async (o) => {
    const r = await g(o);
    if (mode === 'none') return r;
    const out = await r._prf;
    r.getClientExtensionResults = () => ({ prf: { results: { first: out.buffer } } });
    return r;
  };
  return c;
}
const mk = (mode) => wrap(mockCreds(mode), mode);
const base = () => ({ rpId: 'example.test', rpName: 'Aegistor', userId: new Uint8Array(16).fill(1), userName: 'user',
  challenge: new Uint8Array(32).fill(2), getChallenge: new Uint8Array(32).fill(3), prfSalt: new Uint8Array(32).fill(4) });

test('option builders', () => {
  const c = buildCreateOptions(base());
  assert.deepEqual(c.publicKey.pubKeyCredParams.map((p) => p.alg), [-7, -8, -257]);
  assert.equal(c.publicKey.authenticatorSelection.userVerification, 'required');
  assert.ok(c.publicKey.extensions.prf.eval.first instanceof Uint8Array);
  const g = buildGetOptions({ rpId: 'x.test', credentialIds: [new Uint8Array(4)], challenge: base().challenge, prfSalt: base().prfSalt });
  assert.equal(g.publicKey.userVerification, 'required');
  assert.equal(g.publicKey.allowCredentials.length, 1);
  assert.throws(() => buildCreateOptions({ ...base(), prfSalt: new Uint8Array(3) }), PasskeyError);
  assert.throws(() => buildGetOptions({ rpId: 'x', credentialIds: [], challenge: base().challenge, prfSalt: base().prfSalt }), PasskeyError);
});

test('PRF supported at create', async () => {
  const cr = mk('create');
  const r = await enrollPasskey({ credentials: cr, ...base() });
  assert.equal(r.supported, true);
  assert.equal(r.prfFirst.length, 32);
  const d = detectPrfSupport(await mk('create').create(buildCreateOptions(base())));
  assert.deepEqual([d.supported, d.evaluatedAtCreate], [true, true]);
});

test('PRF only on get', async () => {
  const cr = mk('get-only');
  const d = detectPrfSupport(await cr.create(buildCreateOptions(base())));
  assert.deepEqual([d.supported, d.evaluatedAtCreate, d.needsAssertion], [true, false, true]);
  const r = await enrollPasskey({ credentials: cr, ...base() });
  assert.equal(r.supported, true);
  assert.equal(r.prfFirst.length, 32);
});

test('PRF unsupported falls back to recovery', async () => {
  const cr = mk('none');
  const r = await enrollPasskey({ credentials: cr, ...base() });
  assert.equal(r.supported, false);
  assert.equal(r.prfFirst, undefined);
  assert.equal(detectPrfSupport({}).supported, false);
  const rec = new Uint8Array(32).fill(5);
  const en = [makeEnrollment({ credentialId: r.credentialId, label: 'k', prfSalt: base().prfSalt, wrappedDekRef: 'w1' })];
  const res = await unlock({ methods: [passkeyMethod({ credentials: cr, rpId: 'example.test', enrollments: en, challenge: base().challenge, purpose: 'vault' }),
    { type: 'recovery', run: async () => rec }], verify: async () => true });
  assert.equal(res.type, 'recovery');
  assert.equal(res.index, 1);
});

test('KEK derivation: deterministic, separated, rejects short', async () => {
  const prf = Uint8Array.from({ length: 32 }, (_, i) => i + 9); // non-constant
  const a = await deriveKekFromPrf(prf, { credentialId: new Uint8Array([1]), purpose: 'vault' });
  assert.deepEqual(a, await deriveKekFromPrf(prf, { credentialId: new Uint8Array([1]), purpose: 'vault' }));
  assert.notDeepEqual(a, await deriveKekFromPrf(prf, { credentialId: new Uint8Array([2]), purpose: 'vault' }));
  assert.notDeepEqual(a, await deriveKekFromPrf(prf, { credentialId: new Uint8Array([1]), purpose: 'other' }));
  await assert.rejects(deriveKekFromPrf(new Uint8Array(16), { credentialId: new Uint8Array([1]), purpose: 'v' }), { code: 'PRF_TOO_SHORT' });
});

async function enrollTwo() {
  const cr = mk('create');
  const out = [];
  for (const label of ['laptop', 'yubikey']) {
    const r = await enrollPasskey({ credentials: cr, ...base() });
    out.push({ r, e: makeEnrollment({ credentialId: r.credentialId, label, prfSalt: base().prfSalt, transports: r.transports, wrappedDekRef: 'w-' + label, deviceBound: label === 'laptop' }) });
  }
  return { cr, out };
}

test('multiple enrollments unlock; each authenticator yields its own KEK', async () => {
  const { cr, out } = await enrollTwo();
  let s = createEnrollmentState();
  for (const { e } of out) s = addEnrollment(s, e);
  assert.equal(s.enrollments.length, 2);
  assert.throws(() => addEnrollment(s, out[0].e), { code: 'DUPLICATE' });
  const res = await unlock({ methods: [passkeyMethod({ credentials: cr, rpId: 'example.test', enrollments: s.enrollments, challenge: base().challenge, purpose: 'vault' })], verify: async () => true });
  assert.equal(res.type, 'passkey');
  const expected = await Promise.all(out.map(({ r }) => deriveKekFromPrf(r.prfFirst, { credentialId: r.credentialId, purpose: 'vault' })));
  assert.ok(expected.some((k) => toB64u(k) === toB64u(res.kek)));
});

test('revoke and remove, last-method guard', async () => {
  const { out } = await enrollTwo();
  let s = createEnrollmentState();
  for (const { e } of out) s = addEnrollment(s, e);
  s = revokeEnrollment(s, out[0].e.credentialId);
  assert.equal(activeCredentials(s).length, 1);
  assert.throws(() => revokeEnrollment(s, out[1].e.credentialId), { code: 'LAST_UNLOCK_METHOD' });
  assert.throws(() => removeEnrollment(s, out[1].e.credentialId), { code: 'LAST_UNLOCK_METHOD' });
  // removing the already-revoked one is fine
  assert.equal(removeEnrollment(s, out[0].e.credentialId).enrollments.length, 1);
  assert.throws(() => removeEnrollment(s, 'nope'), { code: 'NOT_FOUND' });
  const withRec = { ...s, hasRecoveryWrapping: true };
  assert.equal(removeEnrollment(withRec, out[1].e.credentialId).enrollments.length, 1);
  // original state untouched (immutability)
  assert.equal(s.enrollments.length, 2);
});

test('orchestrator: order, verify, generic failure', async () => {
  const k = new Uint8Array(32).fill(1);
  const secret = 'SECRET-DETAIL';
  const r = await unlock({ methods: [
    { type: 'passkey', run: async () => { throw new Error(secret); } },
    { type: 'recovery', run: async () => new Uint8Array(5) },
    { type: 'passphrase', run: async () => k },
  ], verify: async () => true });
  assert.equal(r.type, 'passphrase');
  assert.equal(r.index, 2);
  const bad = await unlock({ methods: [{ type: 'a', run: async () => k }, { type: 'b', run: async () => new Uint8Array(32).fill(2) }], verify: async (kk) => kk[0] === 2 });
  assert.equal(bad.type, 'b');
  await assert.rejects(unlock({ methods: [{ type: 'passkey', run: async () => { throw new Error(secret); } }], verify: async () => true }), (e) => {
    assert.ok(e instanceof UnlockError);
    assert.ok(!JSON.stringify(e.attempted).includes(secret) && !e.message.includes(secret));
    return true;
  });
});

// ---- regression tests for security review ----
const verifyTrue = async () => true;

test('REG unlock requires verify and zeroes KEKs from failed attempts', async () => {
  const k = new Uint8Array(32).fill(1);
  await assert.rejects(unlock({ methods: [{ type: 'a', run: async () => k }] }), { code: 'INVALID_INPUT' });
  await assert.rejects(unlock({ methods: [{ type: 'a', run: async () => k }], verify: 'yes' }), { code: 'INVALID_INPUT' });
  assert.ok(k.every((b) => b === 1)); // not even run without verify
  const bad = new Uint8Array(32).fill(7), wrongSize = new Uint8Array(5).fill(7), thrower = new Uint8Array(32).fill(8);
  const good = new Uint8Array(32).fill(9);
  const r = await unlock({
    methods: [{ type: 'a', run: async () => bad }, { type: 'b', run: async () => wrongSize }, { type: 'c', run: async () => thrower }, { type: 'd', run: async () => good }],
    verify: async (kk) => { if (kk === thrower) throw new Error('x'); return kk === good; },
  });
  assert.equal(r.type, 'd');
  assert.ok(bad.every((b) => b === 0) && wrongSize.every((b) => b === 0) && thrower.every((b) => b === 0));
  assert.ok(good.every((b) => b === 9));
  // truthy-but-not-true does not count as success
  await assert.rejects(unlock({ methods: [{ type: 'a', run: async () => new Uint8Array(32).fill(2) }], verify: async () => 1 }), UnlockError);
});

test('REG strict canonical base64url ids; PasskeyError not DOMException', () => {
  const id = new Uint8Array(16).fill(0xff); // 'AQ' style aliasing needs a partial last char: use 1 byte
  const e1 = makeEnrollment({ credentialId: new Uint8Array([1]), label: 'a', prfSalt: base().prfSalt, wrappedDekRef: 'w' });
  assert.equal(e1.credentialId, 'AQ');
  assert.throws(() => makeEnrollment({ credentialId: 'AR', label: 'a', prfSalt: base().prfSalt, wrappedDekRef: 'w' }), { code: 'INVALID_INPUT' });
  for (const bad of ['A', '!!!', 'AQ==', 'a b', '', 'A'.repeat(5000)]) {
    assert.throws(() => makeEnrollment({ credentialId: bad, label: 'a', prfSalt: base().prfSalt, wrappedDekRef: 'w' }), (e) => e instanceof PasskeyError);
    assert.throws(() => fromB64u(bad), (e) => e instanceof PasskeyError);
  }
  assert.throws(() => fromB64u('AR'), PasskeyError);
  assert.deepEqual(fromB64u('AQ'), new Uint8Array([1]));
  assert.throws(() => makeEnrollment({ credentialId: id, label: 'a', prfSalt: 'AR', wrappedDekRef: 'w' }), PasskeyError);
  // non-canonical id smuggled into state cannot dedupe as a different credential
  let s = addEnrollment(createEnrollmentState(), e1);
  assert.throws(() => addEnrollment(s, { ...e1, credentialId: 'AR' }), PasskeyError);
  assert.throws(() => removeEnrollment(s, 'AR'), PasskeyError);
});

test('REG last-method guard counts active AFTER change; duplicates cannot bypass', () => {
  const mkE = (n, ref = 'w' + n) => makeEnrollment({ credentialId: new Uint8Array([n]), label: 'k' + n, prfSalt: base().prfSalt, wrappedDekRef: ref });
  const a = mkE(1), b = mkE(2);
  // legacy/hostile state: same id appears twice (one revoked first, one active) plus another active
  const dupRevoked = { ...a, revokedAt: '2020-01-01T00:00:00.000Z' };
  let s = { enrollments: [dupRevoked, a], hasRecoveryWrapping: false };
  // find-first would see the revoked one and skip the guard; the guard must still block (it removes the only active)
  assert.throws(() => removeEnrollment(s, a.credentialId), { code: 'LAST_UNLOCK_METHOD' });
  assert.throws(() => revokeEnrollment(s, a.credentialId), { code: 'LAST_UNLOCK_METHOD' });
  s = { enrollments: [dupRevoked, a, b], hasRecoveryWrapping: false };
  assert.equal(activeCredentials(removeEnrollment(s, a.credentialId)).length, 1);
  // with a recovery wrapping the last one may go
  assert.equal(removeEnrollment({ enrollments: [a], hasRecoveryWrapping: true }, a.credentialId).enrollments.length, 0);
});

test('REG revoke drops wrappedDekRef and marks revoked; revoked cannot unlock', async () => {
  const cr = mk('create');
  const r1 = await enrollPasskey({ credentials: cr, ...base() });
  const r2 = await enrollPasskey({ credentials: cr, ...base() });
  const mkE = (r, ref) => makeEnrollment({ credentialId: r.credentialId, label: 'k', prfSalt: base().prfSalt, wrappedDekRef: ref });
  let s = addEnrollment(addEnrollment(createEnrollmentState(), mkE(r1, 'w1')), mkE(r2, 'w2'));
  s = revokeEnrollment(s, toB64u(r1.credentialId));
  const rev = s.enrollments[0];
  assert.equal(rev.revoked, true);
  assert.ok(rev.revokedAt);
  assert.ok(!('wrappedDekRef' in rev));
  assert.equal(s.enrollments[1].wrappedDekRef, 'w2');
  assert.equal(activeCredentials(s).length, 1);
  // a revoked enrollment that someone re-adds a ref to is still not active
  assert.equal(activeCredentials({ ...s, enrollments: [{ ...rev, wrappedDekRef: 'w1' }] }).length, 0);
  // passkeyMethod will not offer the revoked credential
  await assert.rejects(unlock({ methods: [passkeyMethod({ credentials: { get: async () => assert.fail('no get') }, rpId: 'example.test', enrollments: [rev], challenge: base().challenge, purpose: 'v' })], verify: verifyTrue }), UnlockError);
});

test('REG degenerate PRF outputs rejected; oversized inputs rejected', async () => {
  for (const fill of [0, 9, 255]) {
    await assert.rejects(deriveKekFromPrf(new Uint8Array(32).fill(fill), { credentialId: new Uint8Array([1]), purpose: 'v' }), { code: 'PRF_INVALID' });
  }
  assert.equal(detectPrfSupport({ getClientExtensionResults: () => ({ prf: { enabled: true, results: { first: new Uint8Array(32) } } }) }).supported, false);
  await assert.rejects(deriveKekFromPrf(new Uint8Array(100000).map((_, i) => i), { credentialId: new Uint8Array([1]), purpose: 'v' }), { code: 'INVALID_INPUT' });
  await assert.rejects(deriveKekFromPrf(Uint8Array.from({ length: 32 }, (_, i) => i), { credentialId: new Uint8Array(5000), purpose: 'v' }), { code: 'INVALID_INPUT' });
  assert.throws(() => buildGetOptions({ rpId: 'x', credentialIds: new Array(1000).fill(new Uint8Array(1)), challenge: base().challenge, prfSalt: base().prfSalt }), PasskeyError);
  assert.throws(() => buildCreateOptions({ ...base(), rpName: 'x'.repeat(5000) }), PasskeyError);
  assert.throws(() => buildCreateOptions({ ...base(), challenge: new Uint8Array(100000) }), PasskeyError);
  // enrollment with a zero-PRF authenticator degrades to unsupported
  const zeroCreds = { create: async () => ({ rawId: new Uint8Array([1]).buffer, getClientExtensionResults: () => ({ prf: { enabled: true, results: { first: new Uint8Array(32) } } }) }), get: async () => assert.fail('n/a') };
  const r = await enrollPasskey({ credentials: zeroCreds, ...base() });
  assert.equal(r.supported, false);
});

test('enrollPasskey surfaces the ES256 public key (SPKI) only when the browser exposes it', async () => {
  const spki = new Uint8Array(91).fill(3);
  const wrap = (cr, alg) => ({ ...cr, async create(o) { const c = await cr.create(o); c.response = { ...(c.response || {}), getPublicKey: () => spki.buffer, getPublicKeyAlgorithm: () => alg }; return c; }, get: cr.get?.bind(cr) });
  const withKey = await enrollPasskey({ credentials: wrap(mk('create'), -7), ...base() });
  assert.deepEqual(Array.from(withKey.publicKey), Array.from(spki));
  const wrongAlg = await enrollPasskey({ credentials: wrap(mk('create'), -257), ...base() });
  assert.equal(wrongAlg.publicKey, undefined);
  const none = await enrollPasskey({ credentials: mk('create'), ...base() });
  assert.equal(none.publicKey, undefined);
});
