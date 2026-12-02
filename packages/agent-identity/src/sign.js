// SPDX-License-Identifier: Apache-2.0
// Signer for tests and first-party clients. Not needed by verifiers.
import { randomBytes, createHash } from 'node:crypto';
import { buildSignatureBase, normalizeHeaders } from './base.js';
import { serializeString, serializeInnerList } from './sf.js';

/**
 * @typedef {object} SignOptions
 * @property {CryptoKey} privateKey Ed25519 private key
 * @property {string} keyid
 * @property {string} signatureAgent https URL of the agent's directory/origin
 * @property {number} [created] epoch seconds (default now)
 * @property {number} [expires] epoch seconds (default created + 300)
 * @property {string} [nonce] default 32 random bytes, base64
 * @property {string} [tag] default "web-bot-auth"
 * @property {string} [alg] default "ed25519" (overridable for negative tests)
 * @property {string[]} [components] default ["@method","@target-uri","signature-agent"]
 * @property {string|Uint8Array} [body] when given, a sha-256 `content-digest` header is added and covered
 * @property {string} [label] default "sig1"
 */

/**
 * Returns a NEW headers object (lowercase keys) with signature-agent, signature-input
 * and signature added. The request's other headers are preserved.
 * @param {{method: string, url: string, headers?: any}} request
 * @param {SignOptions} o
 * @returns {Promise<Record<string,string>>}
 */
export async function signRequest(request, o) {
  const created = o.created ?? Math.floor(Date.now() / 1000);
  const label = o.label ?? 'sig1';
  /** @type {Record<string,string>} */
  const out = {};
  for (const [k, v] of normalizeHeaders(request.headers ?? {})) out[k] = v.join(', ');
  out['signature-agent'] = serializeString(o.signatureAgent);
  /** @type {Array<[string, string|number]>} */
  const params = [['created', created], ['expires', o.expires ?? created + 300],
    ['keyid', o.keyid], ['alg', o.alg ?? 'ed25519'],
    ['nonce', o.nonce ?? randomBytes(32).toString('base64')], ['tag', o.tag ?? 'web-bot-auth']];
  const components = [...(o.components ?? ['@method', '@target-uri', 'signature-agent'])];
  if (o.body !== undefined && o.body !== null) {
    out['content-digest'] = `sha-256=:${createHash('sha256').update(o.body).digest('base64')}:`;
    if (!components.includes('content-digest')) components.push('content-digest');
  }
  const il = { components, params };
  const base = buildSignatureBase({ ...request, headers: out }, il);
  const sig = Buffer.from(await globalThis.crypto.subtle.sign('Ed25519', o.privateKey, Buffer.from(base, 'utf8')));
  out['signature-input'] = `${label}=${serializeInnerList(il)}`;
  out.signature = `${label}=:${sig.toString('base64')}:`;
  return out;
}
