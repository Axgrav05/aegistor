// SPDX-License-Identifier: Apache-2.0
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  signRequest, verifyAgentRequest, classifyRequest, classifyRequestDetailed,
  createMemoryReplayCache, buildSignatureBase, parsePoppySessionHeader,
} from '../src/index.js';

const NOW = 1_700_000_000; // seconds
const AGENT = 'https://agent.example';
const URL_ = 'https://shop.example/api/v1/items?a=1';

const kp = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
const jwk = await crypto.subtle.exportKey('jwk', kp.publicKey);
const other = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);

function opts(over = {}) {
  return {
    now: NOW * 1000,
    maxSkewSeconds: 30,
    requiredTag: 'web-bot-auth',
    replayCache: createMemoryReplayCache(),
    resolveKey: async (sa, keyid) => (sa === AGENT && keyid === 'k1' ? jwk : null),
    ...over,
  };
}
async function signed(over = {}, req = {}) {
  const request = { method: 'GET', url: URL_, headers: { accept: 'text/html' }, ...req };
  const headers = await signRequest(request, {
    privateKey: kp.privateKey, keyid: 'k1', signatureAgent: AGENT, created: NOW, ...over,
  });
  return { ...request, headers };
}
const reason = async (req, o) => (await verifyAgentRequest(req, o ?? opts())).reason;

test('valid signature verifies and returns agent', async () => {
  const r = await verifyAgentRequest(await signed(), opts());
  assert.deepEqual(r, { ok: true, agent: { keyid: 'k1', signatureAgent: AGENT } });
});

test('signature base has exact RFC 9421 layout', () => {
  const base = buildSignatureBase(
    { method: 'POST', url: 'https://Example.com:443/a/b?x=1', headers: { 'signature-agent': '"https://a.example"', 'content-type': 'text/plain' } },
    { components: ['@method', '@authority', '@target-uri', '@path', '@query', 'signature-agent', 'content-type'],
      params: [['created', 5], ['keyid', 'k'], ['tag', 'web-bot-auth']] });
  assert.equal(base, [
    '"@method": POST', '"@authority": example.com', '"@target-uri": https://example.com/a/b?x=1',
    '"@path": /a/b', '"@query": ?x=1', '"signature-agent": "https://a.example"', '"content-type": text/plain',
    '"@signature-params": ("@method" "@authority" "@target-uri" "@path" "@query" "signature-agent" "content-type");created=5;keyid="k";tag="web-bot-auth"',
  ].join('\n'));
});

test('empty query serializes as "?"', () => {
  const base = buildSignatureBase({ method: 'GET', url: 'https://e.com', headers: {} },
    { components: ['@path', '@query'], params: [] });
  assert.equal(base.split('\n').slice(0, 2).join('|'), '"@path": /|"@query": ?');
});

test('tampered method / url / signed header are rejected', async () => {
  const c = ['@method', '@target-uri', '@authority', 'signature-agent', 'content-type'];
  const base = await signed({ components: c }, { method: 'POST', headers: { 'content-type': 'a/b' } });
  assert.equal((await verifyAgentRequest(base, opts())).ok, true);
  assert.equal(await reason({ ...base, method: 'DELETE' }, opts()), 'bad-signature');
  assert.equal(await reason({ ...base, url: 'https://shop.example/api/v1/items?a=2' }, opts()), 'bad-signature');
  assert.equal(await reason({ ...base, url: 'https://evil.example/api/v1/items?a=1' }, opts()), 'bad-signature');
  assert.equal(await reason({ ...base, headers: { ...base.headers, 'content-type': 'x/y' } }, opts()), 'bad-signature');
});

test('swapped Signature-Agent is rejected', async () => {
  const r = await signed();
  const forged = { ...r, headers: { ...r.headers, 'signature-agent': '"https://evil.example"' } };
  const o = opts({ resolveKey: async () => jwk });
  assert.equal(await reason(forged, o), 'bad-signature');
});

test('expired and future-dated', async () => {
  assert.equal(await reason(await signed({ created: NOW - 1000, expires: NOW - 800 })), 'expired');
  assert.equal((await verifyAgentRequest(await signed({ created: NOW - 100, expires: NOW - 20 }), opts())).ok, true); // within skew
  assert.equal(await reason(await signed({ created: NOW + 1000, expires: NOW + 1300 })), 'created-in-future');
  assert.equal((await verifyAgentRequest(await signed({ created: NOW + 10, expires: NOW + 300 }), opts())).ok, true); // within skew
  assert.equal(await reason(await signed({ expires: NOW - 1 + 0, created: NOW })), 'bad-lifetime');
  assert.equal(await reason(await signed({ created: NOW, expires: NOW + 999999 })), 'bad-lifetime');
});

test('wrong tag, wrong alg', async () => {
  assert.equal(await reason(await signed({ tag: 'other' })), 'tag-mismatch');
  assert.equal(await reason(await signed({ alg: 'rsa-pss-sha512' })), 'unsupported-alg');
  assert.equal(await reason(await signed({ alg: 'ECDSA-P256-SHA256' })), 'unsupported-alg');
});

test('missing required component / unsupported component', async () => {
  assert.equal(await reason(await signed({ components: ['signature-agent'] })), 'missing-component');
  assert.equal(await reason(await signed({ components: ['@authority'] })), 'missing-component');
  await assert.rejects(signed({ components: ['@authority', 'signature-agent', '@scheme'] }), { code: 'unsupported-component' });
  const base = await signed();
  for (const c of ['@scheme', '@query-param', '@status', 'signature', 'Content-Type']) {
    const forged = mutate(base, (x) => { x['signature-input'] = x['signature-input'].replace('"@method"', `"@method" "${c}"`); });
    assert.equal(await reason(forged), 'unsupported-component', c);
  }
  // dropping signature-agent from requiredComponents does not disable the requirement
  const r = await signed({ components: ['@authority'] });
  assert.equal(await reason(r, opts({ requiredComponents: ['@authority'] })), 'missing-component');
  // covered header absent from request
  await assert.rejects(signed({ components: ['@authority', 'signature-agent', 'x-missing'] }));
});

test('replayed nonce rejected; distinct nonce ok; failed sig does not poison cache', async () => {
  const o = opts();
  const r = await signed({ nonce: 'n-1' });
  assert.equal((await verifyAgentRequest(r, o)).ok, true);
  assert.equal(await reason(r, o), 'replay');
  assert.equal((await verifyAgentRequest(await signed({ nonce: 'n-2' }), o)).ok, true);
  const o2 = opts();
  const t = await signed({ nonce: 'n-3', components: ['@method', '@target-uri', 'signature-agent'] });
  assert.equal(await reason({ ...t, method: 'POST' }, o2), 'bad-signature');
  assert.equal((await verifyAgentRequest(t, o2)).ok, true);
});

test('nonce required by default; without it falls back to keyid+created+signature', async () => {
  const r = await signed();
  // Strip nonce from the params: signature no longer matches, but the nonce policy fires first.
  const stripped = mutate(r, (x) => { x['signature-input'] = x['signature-input'].replace(/;nonce="[^"]*"/, ''); });
  assert.equal(await reason(stripped), 'missing-nonce');
  assert.equal(await reason(stripped, opts({ requireNonce: false })), 'bad-signature');
});

test('unknown key and resolver failure fail closed', async () => {
  assert.equal(await reason(await signed({ keyid: 'zzz' })), 'unknown-key');
  assert.equal(await reason(await signed(), opts({ resolveKey: async () => { throw new Error('secret'); } })), 'key-resolution-failed');
  const wrong = { ...jwk, x: (await crypto.subtle.exportKey('jwk', other.publicKey)).x };
  assert.equal(await reason(await signed(), opts({ resolveKey: async () => wrong })), 'bad-signature');
  assert.equal(await reason(await signed(), opts({ resolveKey: async () => ({ ...jwk, d: 'x' }) })), 'bad-key');
  assert.equal(await reason(await signed(), opts({ resolveKey: async () => ({ ...jwk, crv: 'P-256' }) })), 'bad-key');
});

test('signature-agent must be an https URL', async () => {
  for (const sa of ['http://agent.example', 'ftp://x', 'not a url', 'https://u:p@agent.example']) {
    const r = await signed({ signatureAgent: sa });
    assert.equal(await reason(r, opts({ resolveKey: async () => jwk })), 'invalid-signature-agent', sa);
  }
});

test('Signature-Agent dictionary form with matching label accepted', async () => {
  const r = await signed();
  // Re-sign over a dictionary-form header value.
  const headers = { ...r.headers, 'signature-agent': `sig1="${AGENT}"` };
  delete headers['signature-input']; delete headers.signature;
  const h2 = await signRequest({ ...r, headers }, { privateKey: kp.privateKey, keyid: 'k1', signatureAgent: AGENT, created: NOW });
  h2['signature-agent'] = `sig1="${AGENT}"`; // signer quotes; verify the dict form by signing it for real below
  const base = buildSignatureBase({ ...r, headers: h2 }, { components: ['@method', '@target-uri', 'signature-agent'],
    params: [['created', NOW], ['expires', NOW + 300], ['keyid', 'k1'], ['alg', 'ed25519'], ['nonce', 'dn'], ['tag', 'web-bot-auth']] });
  const sig = Buffer.from(await crypto.subtle.sign('Ed25519', kp.privateKey, Buffer.from(base))).toString('base64');
  h2['signature-input'] = 'sig1=("@method" "@target-uri" "signature-agent");created=1700000000;expires=1700000300;keyid="k1";alg="ed25519";nonce="dn";tag="web-bot-auth"';
  h2.signature = `sig1=:${sig}:`;
  assert.equal((await verifyAgentRequest({ ...r, headers: h2 }, opts())).ok, true);
  h2['signature-agent'] = `other="${AGENT}"`;
  assert.equal(await reason({ ...r, headers: h2 }), 'bad-signature-agent');
});

function mutate(r, f) { const headers = { ...r.headers }; f(headers); return { ...r, headers }; }

test('malformed headers are rejected', async () => {
  const r = await signed();
  const cases = {
    'signature-input': ['', 'sig1', 'sig1=(', 'sig1=("@authority"', 'sig1=("@authority" "signature-agent");created=1.5',
      'sig1=("@authority");keyid', 'sig1=("@authority"), ', 'sig1=("@authority";sf)', 'sig1=(@authority)',
      'sig1=("@authority" "@authority")', 'sig1=("a\\q")', 'sig1=("@authority");tag=web-bot-auth', 'SIG1=("@authority")',
      'sig1=("@authority");created=1;created=2', 'sig1=("@authority")\u0000'],
    signature: ['', 'sig1', 'sig1=abc', 'sig1=:***:', 'sig1=:YQ=:', 'sig1=::', 'sig1=:AAAA:,'],
  };
  for (const [h, vals] of Object.entries(cases)) {
    for (const v of vals) {
      const res = await verifyAgentRequest(mutate(r, (x) => { x[h] = v; }), opts());
      assert.equal(res.ok, false, `${h}: ${JSON.stringify(v)}`);
    }
  }
  assert.equal(await reason(mutate(r, (x) => { x['signature-agent'] = 'https://agent.example'; })), 'bare-key');
  assert.equal(await reason(mutate(r, (x) => { delete x.signature; })), 'missing-signature');
  assert.equal(await reason(mutate(r, (x) => { delete x['signature-input']; })), 'missing-signature-input');
  assert.equal(await reason(mutate(r, (x) => { delete x['signature-agent']; })), 'missing-signature-agent');
  assert.equal(await reason(mutate(r, (x) => { x['signature-input'] += ';bogus=1'; })), 'unknown-parameter');
});

test('duplicate labels and duplicate headers rejected', async () => {
  const r = await signed();
  const si = r.headers['signature-input'];
  assert.equal(await reason(mutate(r, (x) => { x['signature-input'] = `${si}, ${si}`; })), 'duplicate-label');
  assert.equal(await reason(mutate(r, (x) => { x.signature = `${x.signature}, ${x.signature}`; })), 'duplicate-label');
  assert.equal(await reason(mutate(r, (x) => { x.signature = [x.signature, x.signature]; })), 'duplicate-header');
  // two header keys differing only in case
  assert.equal(await reason(mutate(r, (x) => { x['Signature'] = x.signature; })), 'duplicate-header');
});

test('multiple labels: only the tagged one is used; ambiguity rejected', async () => {
  const r = await signed();
  const si = r.headers['signature-input'];
  const sg = r.headers.signature;
  const decoy = `decoy=("@authority");created=1700000000;keyid="k1";alg="ed25519";tag="other"`;
  const ok = mutate(r, (x) => { x['signature-input'] = `${decoy}, ${si}`; x.signature = `decoy=:${'A'.repeat(86)}==:, ${sg}`; });
  assert.equal((await verifyAgentRequest(ok, opts())).ok, true);
  const amb = mutate(r, (x) => { x['signature-input'] = `${si}, ${si.replace('sig1', 'sig2')}`; x.signature = `${sg}, ${sg.replace('sig1', 'sig2')}`; });
  assert.equal(await reason(amb), 'ambiguous-signatures');
  assert.equal(await reason(mutate(r, (x) => { x.signature = `other=:${'A'.repeat(86)}==:`; })), 'missing-signature-for-label');
});

test('bad signature length / flipped byte', async () => {
  const r = await signed();
  assert.equal(await reason(mutate(r, (x) => { x.signature = 'sig1=:AAAA:'; })), 'bad-signature');
  const sig = Buffer.from(r.headers.signature.slice(6, -1), 'base64'); sig[0] ^= 1;
  assert.equal(await reason(mutate(r, (x) => { x.signature = `sig1=:${sig.toString('base64')}:`; })), 'bad-signature');
});

test('keyidIsThumbprint option', async () => {
  const { createHash } = await import('node:crypto');
  const tp = createHash('sha256').update(`{"crv":"Ed25519","kty":"OKP","x":"${jwk.x}"}`).digest('base64url');
  const o = (extra) => opts({ resolveKey: async (_s, k) => (k === tp || k === 'k1' ? jwk : null), keyidIsThumbprint: true, ...extra });
  assert.equal((await verifyAgentRequest(await signed({ keyid: tp }), o())).ok, true);
  assert.equal(await reason(await signed({ keyid: 'k1' }), o()), 'keyid-mismatch');
});

test('config errors throw', async () => {
  const r = await signed();
  await assert.rejects(verifyAgentRequest(r, { ...opts(), replayCache: undefined }), { code: 'config' });
  await assert.rejects(verifyAgentRequest(r, { ...opts(), resolveKey: undefined }), { code: 'config' });
});

test('classification: declared / invalid-signature / undeclared', async () => {
  const good = await signed();
  assert.equal(await classifyRequest(good, opts()), 'declared');
  const d = await classifyRequestDetailed(await signed({ nonce: 'cls' }), opts());
  assert.equal(d.classification, 'declared'); assert.equal(d.agent.keyid, 'k1');
  const tampered = await signed({ components: ['@method', '@target-uri', 'signature-agent'] });
  assert.equal(await classifyRequest({ ...tampered, method: 'POST' }, opts()), 'invalid-signature');
  assert.equal(await classifyRequest(mutate(good, (x) => { delete x.signature; }), opts()), 'invalid-signature');
  assert.equal(await classifyRequest({ method: 'GET', url: URL_, headers: { 'signature-agent': '"https://x.example"' } }, opts()), 'invalid-signature');
  assert.equal(await classifyRequest({ method: 'GET', url: URL_, headers: { 'user-agent': 'Mozilla/5.0' } }, opts()), 'undeclared');
  assert.equal(await classifyRequest({ method: 'GET', url: URL_, headers: new Headers({ accept: '*/*' }) }, opts()), 'undeclared');
});

test('Headers instances are supported', async () => {
  const r = await signed();
  assert.equal((await verifyAgentRequest({ ...r, headers: new Headers(r.headers) }, opts())).ok, true);
});

test('parsePoppySessionHeader is unverified and strict', () => {
  const b = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
  const r = parsePoppySessionHeader(`${b({ alg: 'ES256' })}.${b({ sub: 'u' })}.sig`);
  assert.equal(r.verified, false);
  assert.equal(r.payload.sub, 'u');
  for (const bad of ['', 'a.b', 'a.b.c.d', '!.!.!', `${b([1])}.${b({})}.x`]) {
    assert.throws(() => parsePoppySessionHeader(bad), { code: 'malformed-jwt' });
  }
});

test('memory replay cache fails closed when full', async () => {
  const c = createMemoryReplayCache({ maxEntries: 1 });
  assert.equal(c.checkAndStore('a', NOW + 100, NOW), true);
  assert.throws(() => c.checkAndStore('b', NOW + 100, NOW), { code: 'replay-cache-full' });
  assert.equal(c.checkAndStore('b', NOW + 100, NOW + 200), true);
});
