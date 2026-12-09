// SPDX-License-Identifier: Apache-2.0
// Pure config helpers (no DOM). Shared by main.js and scripts/serve.js.

export const DEFAULT_AUTO_LOCK_MS = 5 * 60 * 1000;
export const WORKER_PLACEHOLDER = '__WORKER_ORIGIN__';
/** Marks where index.html's CSP may gain the loopback agent link entry. Removed unless the link is switched on. */
export const LINK_PLACEHOLDER = '__LINK_SRC__';
export const LINK_SRC = 'ws://127.0.0.1:*';

/**
 * Accepts a bare origin only: https, or http for loopback dev. Anything else (paths, credentials,
 * queries, other schemes, wildcards, quotes/semicolons that could inject CSP directives) -> null.
 * @param {unknown} value @returns {string|null}
 */
export function parseWorkerOrigin(value) {
  if (typeof value !== 'string' || value.length === 0 || value.length > 253 || /[\s;,'"*]/.test(value)) return null;
  let u;
  try { u = new URL(value); } catch { return null; }
  const loopback = u.hostname === 'localhost' || u.hostname === '127.0.0.1';
  if (u.protocol !== 'https:' && !(u.protocol === 'http:' && loopback)) return null;
  if (u.username || u.password || u.search || u.hash || (u.pathname !== '/' && u.pathname !== '')) return null;
  if (value !== u.origin && value !== `${u.origin}/`) return null;
  return u.origin;
}

/** The CSP string. `workerOrigin` is null when no worker is configured (connect-src 'self' only). `loopbackLink` adds the one
 * narrow entry the local agent bridge needs; it is never on by default. */
export function buildCsp(workerOrigin = null, { loopbackLink = false } = {}) {
  const origin = workerOrigin === null ? null : parseWorkerOrigin(workerOrigin);
  if (workerOrigin !== null && origin === null) throw new Error('invalid worker origin');
  return [
    "default-src 'none'", "script-src 'self'", "style-src 'self'", "img-src 'self' blob:", "manifest-src 'self'",
    // The agent bridge link (design option C) talks to the local aegistor-mcp proxy on loopback. Off unless asked for.
    `connect-src 'self'${origin ? ` ${origin}` : ''}${loopbackLink ? ` ${LINK_SRC}` : ''}`,
    "base-uri 'none'", "form-action 'none'", "frame-ancestors 'none'",
  ].join('; ');
}

/** Reads the origin the dev server substituted into <meta name="aegistor-worker-origin">. Unreplaced placeholder -> null. */
export function readWorkerOrigin(doc, loc = globalThis.location) {
  const v = doc?.querySelector?.('meta[name="aegistor-worker-origin"]')?.content;
  if (v === 'self') return loc?.origin ? parseWorkerOrigin(loc.origin) : null; // dist build: worker is same-origin
  return v === WORKER_PLACEHOLDER ? null : parseWorkerOrigin(v);
}
