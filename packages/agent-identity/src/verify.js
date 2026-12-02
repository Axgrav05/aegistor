// SPDX-License-Identifier: Apache-2.0
import { createHash, timingSafeEqual } from 'node:crypto';
import {
  AgentIdentityError, AgentIdentityConfigError, SignatureParseError, SignatureVerifyError,
} from './errors.js';
import {
  parseInnerListDictionary, parseByteSequenceDictionary, parseStringDictionary, parseSingleString,
} from './sf.js';
import { buildSignatureBase, assertSupportedComponent, normalizeHeaders } from './base.js';

const KNOWN_PARAMS = new Set(['created', 'expires', 'keyid', 'alg', 'nonce', 'tag']);

/**
 * @typedef {object} VerifyOptions
 * @property {(signatureAgent: string, keyid: string) => Promise<JsonWebKey|null|undefined>} resolveKey
 *   Caller-supplied. Returns the Ed25519 public JWK (kty OKP, crv Ed25519) or null. Network/SSRF
 *   policy and caching of key directories are the caller's responsibility.
 * @property {number|(() => number)} [now] epoch milliseconds or a function returning them
 * @property {number} [maxSkewSeconds] default 30
 * @property {number} [maxLifetimeSeconds] max (expires - created), default 300
 * @property {string} [requiredTag] default "web-bot-auth"
 * @property {string[]} [requiredComponents] default ["@method","@target-uri","signature-agent"] (@target-uri
 *   covers authority, path and query); "signature-agent" is always enforced
 * @property {boolean} [requireContentDigest] when request.body is supplied, require a covered
 *   `content-digest` (sha-256) and verify it against the body bytes. Enable on write endpoints.
 * @property {(info: {signatureAgent: string, source?: string}) => boolean|Promise<boolean>} [preAuthRateLimit]
 *   called BEFORE resolveKey; return false to reject ('rate-limited'). `source` is request.source.
 * @property {import('./replay.js').ReplayCache} replayCache required (fail closed)
 * @property {boolean} [requireNonce] default true
 * @property {boolean} [requireExpires] default true
 * @property {boolean} [keyidIsThumbprint] default false; require keyid == RFC 7638 thumbprint of the JWK
 */

/**
 * @typedef {{ok: true, agent: {keyid: string, signatureAgent: string}} | {ok: false, reason: string}} VerifyResult
 */

/** @param {string} code @returns {never} */
const bad = (code) => { throw new SignatureVerifyError(code); };

/**
 * @param {Map<string,string[]>} h @param {string} name
 * @returns {string|undefined}
 */
function single(h, name) {
  const v = h.get(name);
  if (!v || v.length === 0) return undefined;
  if (v.length > 1) throw new SignatureParseError('duplicate-header');
  return v[0];
}

/** True when any signature-related header is present (even if empty). @param {any} headers */
export function hasSignatureHeaders(headers) {
  const h = normalizeHeaders(headers);
  return h.has('signature') || h.has('signature-input') || h.has('signature-agent');
}

/**
 * Extract the agent URL from a Signature-Agent value. Accepts an sf-string
 * (`"https://x"`) or a dictionary with exactly the signature's label (`sig1="https://x"`).
 * @param {string} raw @param {string} label
 */
function parseSignatureAgent(raw, label) {
  let url;
  if (raw.trim().startsWith('"')) {
    url = parseSingleString(raw);
  } else {
    const d = parseStringDictionary(raw);
    if (d.size !== 1 || !d.has(label)) throw new SignatureParseError('bad-signature-agent');
    url = /** @type {string} */ (d.get(label));
  }
  return normalizeAgentOrigin(url);
}

const BAD_SUFFIXES = ['.local', '.internal', '.localhost', '.localdomain', '.lan', '.home', '.corp', '.intranet', '.arpa'];

/**
 * Pre-authentication hygiene for the attacker-chosen Signature-Agent URL. Returns the
 * normalized (lowercase) origin or throws invalid-signature-agent.
 * @param {string} url
 */
function normalizeAgentOrigin(url) {
  let u;
  try { u = new URL(url); } catch { return bad('invalid-signature-agent'); }
  const m = /^https:\/\/([^/?#]*)/i.exec(url);
  const authority = m ? m[1] : '';
  const host = u.hostname;
  if (u.protocol !== 'https:' || !host || authority.includes('@') || url.includes('#')
    || u.username || u.password || u.hash || u.port !== '' || /:\d*$/.test(authority)) {
    return bad('invalid-signature-agent');
  }
  if (host.startsWith('[') || host.includes(':')) return bad('invalid-signature-agent'); // IPv6 literal
  if (host.endsWith('.') || !host.includes('.')) return bad('invalid-signature-agent'); // single label
  const labels = host.split('.');
  if (/^\d+$/.test(labels[labels.length - 1]) || /^0x/i.test(labels[labels.length - 1])) return bad('invalid-signature-agent'); // IPv4
  if (host === 'localhost' || BAD_SUFFIXES.some((x) => host.endsWith(x))) return bad('invalid-signature-agent');
  return u.origin;
}

/**
 * Content-Digest (sha-256) enforcement against the actual body bytes.
 * @param {any} request @param {{components: string[]}} il @param {Map<string,string[]>} headers @param {VerifyOptions} options
 */
function verifyBodyDigest(request, il, headers, options) {
  const body = request.body;
  const hasBody = body !== undefined && body !== null;
  if (!hasBody) return;
  const covered = il.components.includes('content-digest');
  if (!covered) {
    if (options.requireContentDigest) bad('missing-content-digest');
    return;
  }
  if (typeof body !== 'string' && !(body instanceof Uint8Array)) bad('bad-body');
  const raw = single(headers, 'content-digest');
  if (raw === undefined) bad('missing-content-digest');
  const d = parseByteSequenceDictionary(/** @type {string} */ (raw));
  const want = d.get('sha-256');
  if (!want) bad('missing-content-digest');
  const got = createHash('sha256').update(body).digest();
  if (want.length !== got.length || !timingSafeEqual(Buffer.from(want), got)) bad('content-digest-mismatch');
}

/** @param {JsonWebKey} jwk @param {string} keyid */
function thumbprint(jwk, keyid) {
  const json = `{"crv":"Ed25519","kty":"OKP","x":"${jwk.x}"}`;
  return createHash('sha256').update(json).digest('base64url') === keyid;
}

/**
 * @param {{method: string, url: string, headers: any, body?: string|Uint8Array|null, source?: string}} request
 * @param {VerifyOptions} options
 * @returns {Promise<VerifyResult>}
 */
export async function verifyAgentRequest(request, options) {
  if (!options || typeof options.resolveKey !== 'function') {
    throw new AgentIdentityConfigError('config', 'resolveKey is required');
  }
  if (!options.replayCache || typeof options.replayCache.checkAndStore !== 'function') {
    throw new AgentIdentityConfigError('config', 'replayCache is required (fail closed)');
  }
  if (!request || typeof request.method !== 'string' || typeof request.url !== 'string') {
    throw new AgentIdentityConfigError('config', 'request needs method, url, headers');
  }
  const skew = options.maxSkewSeconds ?? 30;
  const maxLife = options.maxLifetimeSeconds ?? 300;
  const requiredTag = options.requiredTag ?? 'web-bot-auth';
  const required = [...new Set([...(options.requiredComponents ?? ['@method', '@target-uri', 'signature-agent']), 'signature-agent'])];
  const nowMs = typeof options.now === 'function' ? options.now() : (options.now ?? Date.now());
  const nowSec = Math.floor(nowMs / 1000);
  if (!Number.isFinite(nowSec) || !(skew >= 0) || !requiredTag) {
    throw new AgentIdentityConfigError('config', 'bad now/skew/tag');
  }
  try { new URL(request.url); } catch { throw new AgentIdentityConfigError('config', 'request.url must be absolute'); }
  const headers = normalizeHeaders(request.headers);

  try {
    const rawInput = single(headers, 'signature-input');
    const rawSig = single(headers, 'signature');
    const rawAgent = single(headers, 'signature-agent');
    if (rawInput === undefined) bad('missing-signature-input');
    if (rawSig === undefined) bad('missing-signature');
    if (rawAgent === undefined) bad('missing-signature-agent');

    const inputs = parseInnerListDictionary(/** @type {string} */ (rawInput));
    const sigs = parseByteSequenceDictionary(/** @type {string} */ (rawSig));

    const candidates = [...inputs].filter(([, il]) => il.params.some(([k, v]) => k === 'tag' && v === requiredTag));
    if (candidates.length === 0) bad('tag-mismatch');
    if (candidates.length > 1) bad('ambiguous-signatures');
    const [label, il] = candidates[0];
    const sig = sigs.get(label);
    if (!sig) bad('missing-signature-for-label');

    /** @type {Record<string, string|number>} */
    const p = {};
    for (const [k, v] of il.params) {
      if (!KNOWN_PARAMS.has(k)) bad('unknown-parameter');
      p[k] = v;
    }
    if (p.alg !== 'ed25519') bad('unsupported-alg');
    if (typeof p.keyid !== 'string' || p.keyid === '' || p.keyid.length > 512) bad('bad-keyid');
    if (typeof p.created !== 'number') bad('missing-created');
    if (p.expires !== undefined && typeof p.expires !== 'number') bad('bad-expires');
    if (p.nonce !== undefined && (typeof p.nonce !== 'string' || p.nonce.length < 1 || p.nonce.length > 256)) bad('bad-nonce');
    if (options.requireExpires !== false && p.expires === undefined) bad('missing-expires');
    if (options.requireNonce !== false && p.nonce === undefined) bad('missing-nonce');

    for (const c of il.components) assertSupportedComponent(c);
    for (const c of required) if (!il.components.includes(c)) bad('missing-component');

    const created = /** @type {number} */ (p.created);
    if (created > nowSec + skew) bad('created-in-future');
    if (p.expires !== undefined) {
      const expires = /** @type {number} */ (p.expires);
      if (expires <= created || expires - created > maxLife) bad('bad-lifetime');
      if (expires < nowSec - skew) bad('expired');
    } else if (created < nowSec - maxLife - skew) {
      bad('expired');
    }

    const signatureAgent = parseSignatureAgent(/** @type {string} */ (rawAgent), label);
    const keyid = /** @type {string} */ (p.keyid);

    if (options.preAuthRateLimit) {
      let allowed;
      try { allowed = await options.preAuthRateLimit({ signatureAgent, source: request.source }); } catch { allowed = false; }
      if (!allowed) bad('rate-limited');
    }

    let jwk;
    try { jwk = await options.resolveKey(signatureAgent, keyid); } catch { return { ok: false, reason: 'key-resolution-failed' }; }
    if (!jwk || typeof jwk !== 'object') bad('unknown-key');
    if (jwk.kty !== 'OKP' || jwk.crv !== 'Ed25519' || typeof jwk.x !== 'string' || 'd' in jwk) bad('bad-key');
    if (jwk.kid !== undefined && jwk.kid !== keyid) bad('keyid-mismatch');
    if (jwk.use !== undefined && jwk.use !== 'sig') bad('bad-key');
    if (options.keyidIsThumbprint && !thumbprint(jwk, keyid)) bad('keyid-mismatch');

    const base = buildSignatureBase(request, il, headers);
    let key;
    try {
      key = await globalThis.crypto.subtle.importKey(
        'jwk', { kty: 'OKP', crv: 'Ed25519', x: jwk.x }, { name: 'Ed25519' }, false, ['verify']);
    } catch { return bad('bad-key'); }
    if (sig.length !== 64) bad('bad-signature');
    const good = await globalThis.crypto.subtle.verify({ name: 'Ed25519' }, key, sig, Buffer.from(base, 'utf8'));
    if (!good) bad('bad-signature');

    verifyBodyDigest(request, il, headers, options);

    // Replay check only AFTER authentication so unauthenticated traffic cannot fill the cache.
    // +1: acceptance runs while now <= expires+skew; the cache treats an entry as live while exp > now.
    const exp = (typeof p.expires === 'number' ? p.expires : created + maxLife) + 1;
    const rk = `${signatureAgent}\n${keyid}\n` + (p.nonce !== undefined
      ? `n:${p.nonce}` : `c:${created}:${createHash('sha256').update(sig).digest('base64')}`);
    let fresh;
    try { fresh = await options.replayCache.checkAndStore(rk, exp + skew, nowSec, { signatureAgent, keyid }); } catch (e) {
      return { ok: false, reason: e instanceof AgentIdentityError ? e.code : 'replay-cache-error' };
    }
    if (!fresh) bad('replay');

    return { ok: true, agent: { keyid, signatureAgent } };
  } catch (e) {
    if (e instanceof AgentIdentityConfigError) throw e;
    if (e instanceof AgentIdentityError) return { ok: false, reason: e.code };
    return { ok: false, reason: 'internal-error' }; // fail closed, message not exposed
  }
}

/**
 * @param {{method: string, url: string, headers: any}} request
 * @param {VerifyOptions} options
 * @returns {Promise<{classification: 'declared'|'invalid-signature'|'undeclared', agent?: {keyid: string, signatureAgent: string}, reason?: string}>}
 */
export async function classifyRequestDetailed(request, options) {
  if (!request || typeof request !== 'object') throw new AgentIdentityConfigError('config', 'bad request');
  if (!hasSignatureHeaders(request.headers)) return { classification: 'undeclared' };
  const r = await verifyAgentRequest(request, options);
  return r.ok
    ? { classification: 'declared', agent: r.agent }
    : { classification: 'invalid-signature', reason: r.reason };
}

/**
 * "declared" (valid signature), "invalid-signature" (headers present, failing) or
 * "undeclared" (no signature headers). "undeclared" is NOT "human" and NOT trusted.
 * @param {{method: string, url: string, headers: any}} request
 * @param {VerifyOptions} options
 * @returns {Promise<'declared'|'invalid-signature'|'undeclared'>}
 */
export async function classifyRequest(request, options) {
  return (await classifyRequestDetailed(request, options)).classification;
}
