// SPDX-License-Identifier: Apache-2.0

/**
 * AGENT_KEYS: JSON allowlist (string or object): { "<signatureAgent origin>": [ {keyid, publicKey, expires} ] }.
 * publicKey: Ed25519 public JWK {kty:"OKP", crv:"Ed25519", x}. expires: REQUIRED epoch seconds (integer)
 * or ISO-8601 string; keys at/after expiry are rejected. Unset/empty => resolver returns null (fail closed).
 * Malformed config throws (every signed request then fails closed with 401).
 */
import { validateEd25519PublicKey } from '../../../packages/agent-identity/src/key.js';

const X_RE = /^[A-Za-z0-9_-]{43}$/;

function originOf(s) {
  let u;
  try { u = new URL(s); } catch { throw new Error('AGENT_KEYS: bad signatureAgent'); }
  if (u.protocol !== 'https:') throw new Error('AGENT_KEYS: signatureAgent must be https');
  return u.origin;
}

function expiresSec(v) {
  if (Number.isInteger(v) && v > 0) return v;
  if (typeof v === 'string' && /^\d{4}-\d\d-\d\dT/.test(v)) {
    const ms = Date.parse(v);
    if (Number.isFinite(ms)) return Math.floor(ms / 1000);
  }
  throw new Error('AGENT_KEYS: bad expires');
}

/** @returns {Map<string, Map<string, {jwk: JsonWebKey, expires: number}>>|null} */
export function parseAgentKeys(raw) {
  if (raw === undefined || raw === null || raw === '') return null;
  let cfg = raw;
  if (typeof raw === 'string') { try { cfg = JSON.parse(raw); } catch { throw new Error('AGENT_KEYS: invalid JSON'); } }
  if (!cfg || typeof cfg !== 'object' || Array.isArray(cfg)) throw new Error('AGENT_KEYS: must be an object');
  const out = new Map();
  for (const [agent, list] of Object.entries(cfg)) {
    const origin = originOf(agent);
    if (!Array.isArray(list) || list.length === 0) throw new Error('AGENT_KEYS: key list must be non-empty array');
    const m = out.get(origin) ?? new Map();
    for (const k of list) {
      if (!k || typeof k !== 'object') throw new Error('AGENT_KEYS: bad entry');
      if (typeof k.keyid !== 'string' || k.keyid === '' || k.keyid.length > 256) throw new Error('AGENT_KEYS: bad keyid');
      const j = k.publicKey;
      if (!j || j.kty !== 'OKP' || j.crv !== 'Ed25519' || typeof j.x !== 'string' || !X_RE.test(j.x) || 'd' in j) {
        throw new Error('AGENT_KEYS: publicKey must be an Ed25519 public JWK');
      }
      // WebCrypto accepts any 32 bytes; a small-order or non-point key would let others forge this agent's signatures.
      if (!validateEd25519PublicKey(j.x).ok) throw new Error('AGENT_KEYS: publicKey is not a valid Ed25519 point');
      if (m.has(k.keyid)) throw new Error('AGENT_KEYS: duplicate keyid');
      m.set(k.keyid, { jwk: { kty: 'OKP', crv: 'Ed25519', x: j.x }, expires: expiresSec(k.expires) });
    }
    out.set(origin, m);
  }
  return out;
}

/** Builds resolveKey(signatureAgent, keyid) from env.AGENT_KEYS; `now` is epoch ms. */
export function createEnvKeyResolver(env, now = Date.now) {
  const table = parseAgentKeys(env && env.AGENT_KEYS); // throws on malformed config
  return async (signatureAgent, keyid) => {
    if (!table) return null;
    const e = table.get(signatureAgent)?.get(keyid);
    if (!e || e.expires <= Math.floor(now() / 1000)) return null;
    return e.jwk;
  };
}
