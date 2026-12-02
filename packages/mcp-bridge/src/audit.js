// SPDX-License-Identifier: Apache-2.0
import { createHash, createHmac, randomBytes } from 'node:crypto';

export const GENESIS_HASH = '0'.repeat(64);

/** Deterministic JSON (sorted keys). @param {any} v @returns {string} */
export function canonical(v) {
  if (v === undefined) return 'null';
  if (v === null || typeof v !== 'object') return JSON.stringify(v);
  if (Array.isArray(v)) return `[${v.map(canonical).join(',')}]`;
  return `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${canonical(v[k])}`).join(',')}}`;
}

/**
 * SHA-256, or HMAC-SHA-256 when a key is given.
 * @param {any} v @param {string} [salt] @param {string|Buffer} [key]
 */
export function digest(v, salt = '', key) {
  const h = key !== undefined ? createHmac('sha256', key) : createHash('sha256');
  return h.update(salt).update(canonical(v)).digest('hex');
}

/**
 * @typedef {{seq:number, ts:string, prevHash:string, agentId:string, tool:string, decision:string, argsDigest:string, status:string, hash:string}} AuditEntry
 */

/**
 * Verify a hash chain. Detects edited, reordered, removed (inside the chain) entries.
 * Truncation of the tail is only detectable against an externally stored head hash.
 * @param {AuditEntry[]} entries
 * Pass `hmacKey` to verify a keyed chain (createAuditLog({hmacKey})). A keyed chain cannot be
 * recomputed by someone who can write the log file but lacks the key. Either way, publish
 * head() to an external anchor (another host, append-only store) to detect tail truncation.
 * @param {{expectedHead?: string, hmacKey?: string|Buffer}} [opts]
 * @returns {{ok:boolean, length:number, brokenAt?:number, reason?:string}}
 */
export function verifyAuditChain(entries, opts = {}) {
  let prev = GENESIS_HASH;
  for (let i = 0; i < entries.length; i++) {
    const e = entries[i];
    const { hash, ...body } = e;
    if (e.seq !== i) return { ok: false, length: entries.length, brokenAt: i, reason: 'bad sequence' };
    if (e.prevHash !== prev) return { ok: false, length: entries.length, brokenAt: i, reason: 'prevHash mismatch' };
    if (digest(body, '', opts.hmacKey) !== hash) return { ok: false, length: entries.length, brokenAt: i, reason: 'hash mismatch' };
    prev = hash;
  }
  if (opts.expectedHead !== undefined && opts.expectedHead !== prev) {
    return { ok: false, length: entries.length, reason: 'head mismatch (truncated or replaced)' };
  }
  return { ok: true, length: entries.length };
}

/**
 * Append-only in-memory audit log with optional sink writer (e.g. file appender).
 * Never records raw argument values, only a digest.
 *
 * FAIL CLOSED: if the writer throws, the entry is NOT added (head does not advance, so the
 * sink chain stays contiguous) and append() rethrows. Callers must treat that as "refuse".
 *
 * hmacKey: keys the chain hashes with HMAC-SHA-256. argsDigest then defaults to an HMAC with a
 * random per-process salt (digests are not comparable across restarts and cannot be brute-forced
 * from low-entropy args without the key). Anchor head() externally; see verifyAuditChain.
 * @param {{writer?: (line:string)=>void, now?: ()=>number, salt?: string, hmacKey?: string|Buffer}} [opts]
 */
export function createAuditLog(opts = {}) {
  /** @type {AuditEntry[]} */
  const entries = [];
  let head = GENESIS_HASH;
  const now = opts.now ?? Date.now;
  const argsSalt = opts.salt ?? (opts.hmacKey !== undefined ? randomBytes(16).toString('hex') : '');
  return {
    /** @param {{agentId:string, tool:string, decision:string, args?:any, status:string}} e */
    append(e) {
      const body = {
        seq: entries.length, ts: new Date(now()).toISOString(), prevHash: head,
        agentId: e.agentId, tool: e.tool, decision: e.decision,
        argsDigest: digest(e.args ?? null, argsSalt, opts.hmacKey), status: e.status,
      };
      const entry = { ...body, hash: digest(body, '', opts.hmacKey) };
      if (opts.writer) opts.writer(JSON.stringify(entry)); // throws => nothing recorded
      entries.push(entry);
      head = entry.hash;
      return entry;
    },
    /** Frozen copy of entries. */
    entries: () => entries.map((e) => ({ ...e })),
    head: () => head,
    verifyAuditChain: () => verifyAuditChain(entries, { hmacKey: opts.hmacKey }),
  };
}
