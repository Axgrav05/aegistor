// SPDX-License-Identifier: Apache-2.0
// Same-origin static serving for the web app via Workers static assets (env.ASSETS). /v1/* never reaches here.

/** Same semantics as apps/web/src/config.js buildCsp(null): connect-src 'self' only (same origin, no worker placeholder). */
export const STATIC_CSP = [
  "default-src 'none'", "script-src 'self'", "style-src 'self'", "img-src 'self' blob:", "manifest-src 'self'",
  "connect-src 'self'", "base-uri 'none'", "form-action 'none'", "frame-ancestors 'none'",
].join('; ');

export const SECURITY_HEADERS = {
  'Content-Security-Policy': STATIC_CSP,
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'X-Frame-Options': 'DENY',
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Permissions-Policy': 'publickey-credentials-get=(self), publickey-credentials-create=(self)',
  'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
};

/** True for /v1, /v1/..., including percent-encoded spellings (/%761/...). These must never fall through to assets. */
export function isApiPath(pathname) {
  let d;
  try { d = decodeURIComponent(pathname); } catch { return /^\/(v1|%76%31)(\/|$)/i.test(pathname); }
  return /^\/v1(\/|$)/i.test(d) || /^\/v1(\/|$)/i.test(pathname);
}

const NO_CACHE = /^\/(index\.html|sw\.js|manifest\.json|manifest\.webmanifest)?$/i;

/** Rejects traversal/odd paths before the asset binding sees them. */
function badPath(pathname) {
  let d;
  try { d = decodeURIComponent(pathname); } catch { return true; }
  // Decode twice to catch double-encoding.
  let d2 = d;
  try { d2 = decodeURIComponent(d); } catch { /* keep */ }
  return [d, d2].some((p) => p.includes('\0') || p.includes('\\') || p.split('/').some((s) => s === '..' || s === '.'));
}

function plain(status, text, extra = {}) {
  return new Response(status === 405 ? null : text, {
    status, headers: { 'content-type': 'text/plain; charset=utf-8', ...SECURITY_HEADERS, ...extra },
  });
}

export const hasAssets = (env) => !!(env && env.ASSETS && typeof env.ASSETS.fetch === 'function');

/** @param {Request} request @param {any} env @param {URL} url */
export async function serveStatic(request, env, url) {
  const method = request.method.toUpperCase();
  if (method !== 'GET' && method !== 'HEAD') return plain(405, '', { Allow: 'GET, HEAD' });
  if (!hasAssets(env)) return plain(404, 'Not found');
  if (badPath(url.pathname)) return plain(404, 'Not found');
  let upstream;
  try { upstream = await env.ASSETS.fetch(request); } catch { return plain(404, 'Not found'); }
  const headers = new Headers(upstream.headers);
  for (const [k, v] of Object.entries(SECURITY_HEADERS)) headers.set(k, v);
  if (NO_CACHE.test(url.pathname)) headers.set('Cache-Control', 'no-cache');
  // Re-wrap: Response from fetch may be immutable; keep status/body.
  return new Response(method === 'HEAD' ? null : upstream.body, {
    status: upstream.status, statusText: upstream.statusText, headers,
  });
}
