// SPDX-License-Identifier: Apache-2.0
// UNVERIFIED STUB. Full Poppy (Personal Agent Protocol) session verification is future work.
import { SignatureParseError } from './errors.js';

/**
 * Decode a `Poppy-Session` JWT WITHOUT verifying its signature, audience, expiry or
 * method/URL binding. UNVERIFIED: the output is attacker-controlled data. NEVER use it for
 * authentication or authorization decisions; at most for logging or routing hints.
 * @param {string} value
 * @returns {{verified: false, header: Record<string, unknown>, payload: Record<string, unknown>}}
 */
export function parsePoppySessionHeader(value) {
  if (typeof value !== 'string' || value.length > 8192) throw new SignatureParseError('malformed-jwt');
  const parts = value.trim().split('.');
  if (parts.length !== 3 || parts.some((p) => !/^[A-Za-z0-9_-]*$/.test(p)) || !parts[0] || !parts[1]) {
    throw new SignatureParseError('malformed-jwt');
  }
  /** @param {string} s */
  const dec = (s) => {
    try {
      const o = JSON.parse(Buffer.from(s, 'base64url').toString('utf8'));
      if (o === null || typeof o !== 'object' || Array.isArray(o)) throw new Error();
      return o;
    } catch { throw new SignatureParseError('malformed-jwt'); }
  };
  return { verified: false, header: dec(parts[0]), payload: dec(parts[1]) };
}
