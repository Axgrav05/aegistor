// SPDX-License-Identifier: Apache-2.0

/** Error carrying an HTTP status and a fixed, non-leaky message. */
export class HttpError extends Error {
  /** @param {number} status @param {string} code @param {string} message @param {Record<string,unknown>} [extra] */
  constructor(status, code, message, extra) {
    super(message);
    this.status = status;
    this.code = code;
    this.extra = extra;
  }
}

export const SECURITY_HEADERS = {
  'Strict-Transport-Security': 'max-age=63072000; includeSubDomains',
  'X-Content-Type-Options': 'nosniff',
  'Cache-Control': 'no-store',
  'Referrer-Policy': 'no-referrer',
  'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
  'X-Frame-Options': 'DENY',
};

/** @param {Response} res @param {Record<string,string>} [extra] */
export function withHeaders(res, extra = {}) {
  const h = new Headers(res.headers);
  for (const [k, v] of Object.entries({ ...SECURITY_HEADERS, ...extra })) h.set(k, v);
  return new Response(res.body, { status: res.status, statusText: res.statusText, headers: h });
}

/** @param {unknown} body @param {number} [status] @param {Record<string,string>} [headers] */
export function json(body, status = 200, headers = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', ...headers },
  });
}

/** Uniform error body. Never includes stack traces or caller input. */
export function errorResponse(err, headers = {}) {
  if (err instanceof HttpError) {
    return json({ error: { code: err.code, message: err.message }, ...(err.extra || {}) }, err.status, headers);
  }
  return json({ error: { code: 'internal', message: 'Internal error' } }, 500, headers);
}

/**
 * Read a request body with a hard byte cap (checks Content-Length, then counts streamed bytes).
 * @param {Request} request @param {number} max
 * @returns {Promise<Uint8Array>}
 */
export async function readBodyLimited(request, max) {
  const tooBig = () => new HttpError(413, 'too_large', 'Payload too large');
  const cl = request.headers.get('content-length');
  if (cl !== null && (!/^\d+$/.test(cl) || Number(cl) > max)) throw tooBig();
  if (!request.body) return new Uint8Array(0);
  const reader = request.body.getReader();
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > max) {
      // Do not await: cancelling one branch of a tee'd (cloned) body waits for the other branch and would hang the request.
      reader.cancel().catch(() => {});
      throw tooBig();
    }
    chunks.push(value);
  }
  const out = new Uint8Array(total);
  let o = 0;
  for (const c of chunks) { out.set(c, o); o += c.byteLength; }
  return out;
}

/**
 * Deny-by-default CORS. Only exact origins listed in env.ALLOWED_ORIGINS are permitted.
 * @param {string|null} origin @param {Record<string,any>} env
 * @returns {{present:boolean, allowed:boolean}}
 */
export function checkOrigin(origin, env, selfOrigin = null) {
  if (origin === null) return { present: false, allowed: true }; // non-browser client
  // Same-origin browser requests (e.g. the bundled web app) carry Origin on writes; they are not cross-origin.
  if (selfOrigin && origin === selfOrigin) return { present: false, allowed: true };
  const list = String(env.ALLOWED_ORIGINS || '').split(',').map((s) => s.trim()).filter((s) => s && s !== '*');
  return { present: true, allowed: list.includes(origin) };
}

/** @param {string} origin @param {string[]} methods */
export function corsHeaders(origin, methods) {
  return {
    'Access-Control-Allow-Origin': origin,
    'Access-Control-Allow-Methods': methods.join(', '),
    'Access-Control-Allow-Headers': 'Authorization, Content-Type, If-Match, X-Stepup-Token',
    'Access-Control-Expose-Headers': 'ETag',
    'Access-Control-Max-Age': '600',
    Vary: 'Origin',
  };
}
