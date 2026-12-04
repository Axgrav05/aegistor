// SPDX-License-Identifier: Apache-2.0
import { HttpError, json, errorResponse, withHeaders, readBodyLimited, checkOrigin, corsHeaders } from './http.js';
import { isEnvelope, isDeviceRecord, FILE_ID_RE, DEVICE_ID_RE } from './validate.js';
import { verifyToken as defaultVerify, verifyStepupToken } from './auth.js';
import { createKvStorage } from './kv-adapter.js';
import { createD1Storage } from './d1-adapter.js';
import { deviceOps } from './storage.js';
// Zero-dependency monorepo: sibling packages are imported by relative path (as mcp-bridge tests do).
import { classifyRequestDetailed, hasSignatureHeaders } from '../../../packages/agent-identity/src/index.js';
import { createEnvKeyResolver } from './keys.js';
import { createMemoryReplayStore, defaultReplayStore, replayCacheFromStore } from './replay-store.js';
import { isApiPath, hasAssets, serveStatic } from './static.js';
import { createPairing, redeemPairing } from './pair.js';
import { opForRoute, stepupForRoute } from '../../../packages/anomaly-engine/src/operations.js';
import { postInbox, listInbox, deleteInbox } from './inbox.js';
import { enrollCredential, listCredentials, deleteCredential, issueChallenge, verifyAssertion, consumeStepup, noCredentials, expectedRp } from './stepup.js';

/**
 * @typedef {Object} Options
 * @property {(env: any) => any} [storage] storage factory returning a Storage, a D1 binding or a KV binding
 *   (default: env.AEGISTOR_D1 if bound, else env.AEGISTOR_KV; KV is NOT safe for concurrent writers)
 * @property {typeof defaultVerify} [verifyToken]
 * @property {(info: {ip: string|null, route: string, method: string}, env?: any) => Promise<{allowed: boolean, retryAfter?: number}>|{allowed: boolean, retryAfter?: number}} [rateLimit]
 * @property {(event: {ts: number, device: string|null, route: string, method: string, status: number, bytes: number}) => void} [audit] metadata only
 * @property {() => number} [now] epoch ms
 * @property {(signatureAgent: string, keyid: string) => Promise<JsonWebKey|null>|JsonWebKey|null} [resolveKey]
 *   Ed25519 public JWK lookup for declared agents. Absent => every signed request fails closed (401).
 * @property {{checkAndStore: Function}} [replayCache] default: D1-backed shared store if env.AEGISTOR_D1 is bound, else per-handler memory
 *   Without resolveKey, keys come from env.AGENT_KEYS (see keys.js); unset => fail closed. env.PUBLIC_URL overrides the target-uri base.
 * @property {(request: Request, principal: {device: string, scope: string}) => boolean} [isUser]
 *   default: unsigned + bearer token with role "user". Unsigned requests are "undeclared" unless this says user
 * @property {(event: {ts: number, layer: 'edge', actor: {kind: 'human'|'agent', id: string}, op: string, outcome: 'ok'|'denied'|'error', deviceId?: string}) => void} [anomaly]
 *   receives anomaly-engine shaped events (shared operation vocabulary)
 */

const TEXT = new TextEncoder();
const DEC = new TextDecoder();
const num = (v, d) => (Number.isInteger(Number(v)) && Number(v) > 0 ? Number(v) : d);

/** Route table: [regex, route template, allowed methods, required scope per method]. */
const ROUTES = [
  [/^\/v1\/state$/, '/v1/state', { GET: 'ro', PUT: 'rw' }],
  [/^\/v1\/history$/, '/v1/history', { GET: 'ro' }],
  [/^\/v1\/files\/([^/]*)$/, '/v1/files/:id', { GET: 'ro', PUT: 'rw', DELETE: 'rw' }],
  [/^\/v1\/devices$/, '/v1/devices', { GET: 'ro' }],
  [/^\/v1\/devices\/([^/]*)$/, '/v1/devices/:id', { PUT: 'admin', DELETE: 'admin' }],
  [/^\/v1\/pair$/, '/v1/pair', { POST: 'admin' }],
  [/^\/v1\/pair\/redeem$/, '/v1/pair/redeem', { POST: 'public' }],
  [/^\/v1\/stepup\/credential$/, '/v1/stepup/credential', { POST: 'admin', GET: 'admin' }],
  [/^\/v1\/stepup\/credential\/([^/]*)$/, '/v1/stepup/credential/:id', { DELETE: 'admin' }],
  [/^\/v1\/stepup\/challenge$/, '/v1/stepup/challenge', { POST: 'ro' }],
  [/^\/v1\/stepup\/verify$/, '/v1/stepup/verify', { POST: 'ro' }],
  [/^\/v1\/stepup\/consume$/, '/v1/stepup/consume', { POST: 'ro' }],
  [/^\/v1\/inbox$/, '/v1/inbox', { POST: 'ro', GET: 'rw' }],
  [/^\/v1\/inbox\/([^/]*)$/, '/v1/inbox/:id', { DELETE: 'rw' }],
];
/** Step-up management routes: only a human session (unsigned request, bearer role "user") may reach them. Not delegable to opts.isUser. */
const HUMAN_ONLY_TEMPLATES = new Set(['/v1/stepup/credential', '/v1/stepup/credential/:id', '/v1/stepup/challenge', '/v1/stepup/verify', '/v1/stepup/consume']);
const STEPUP_HEADER = 'x-stepup-token';
/** Step-up action required for a request path (test/diagnostic helper). undefined = path matches no route. */
export function stepupActionForPath(method, pathname) {
  const m = ROUTES.find(([re]) => re.test(pathname));
  return m ? stepupForRoute(method.toUpperCase(), m[1]) : undefined;
}
/** Routes that authenticate by an in-body one-time secret instead of a bearer token (still CORS/rate-limit checked). */
const PUBLIC_TEMPLATES = new Set(['/v1/pair/redeem']);
export const ROUTE_TEMPLATES = ROUTES.flatMap(([, tpl, m]) => Object.keys(m).map((method) => ({ method, route: tpl })));
const RANK = { ro: 1, rw: 2, admin: 3 };
const ID_OK = /^[\w.:@-]{1,64}$/;
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');

const BODY_METHODS = new Set(['PUT', 'POST', 'PATCH']);
const bodyMax = (tpl, env) => (tpl === '/v1/state' ? num(env.MAX_STATE_BYTES, 5 * 1024 * 1024)
  : tpl === '/v1/files/:id' ? num(env.MAX_FILE_BYTES, 10 * 1024 * 1024) : 16 * 1024);

/** Default human classification: valid bearer token with role "user" and no Signature headers. */
export const defaultIsUser = (request, principal) => !hasSignatureHeaders(request.headers) && principal.role === 'user';

/** Target URI for signature verification: PUBLIC_URL (origin plus optional path prefix) + request path/query. */
function publicTarget(env, url) {
  const p = env && env.PUBLIC_URL;
  if (p === undefined || p === null || p === '') return url.href;
  let b;
  try { b = new URL(String(p)); } catch { throw new Error('PUBLIC_URL invalid'); }
  if ((b.protocol !== 'https:' && b.protocol !== 'http:') || b.search || b.hash) throw new Error('PUBLIC_URL invalid');
  return b.origin + b.pathname.replace(/\/+$/, '') + url.pathname + url.search;
}

const etag = (rev) => `"${rev}"`;
const histKey = (rev) => `hist/${String(rev).padStart(12, '0')}`;

/** Accepts a Storage, a D1 binding or a KV binding; always returns a full Storage. */
export function resolveStorage(x) {
  let st = x;
  if (typeof x.prepare === 'function' && typeof x.batch === 'function') st = createD1Storage(x);
  else if (typeof x.getWithMetadata === 'function') st = createKvStorage(x);
  return typeof st.putDevice === 'function' && typeof st.revokeDevice === 'function' ? st : { ...st, ...deviceOps(st) };
}

export function createHandler(opts = {}) {
  const now = opts.now || Date.now;
  const verify = opts.verifyToken || defaultVerify;
  // Replay cache: explicit option, else D1-backed when env.AEGISTOR_D1 is bound (shared, atomic), else memory.
  const memoryStore = createMemoryReplayStore({ now });
  const d1Stores = new WeakMap();
  const replayFor = (env) => {
    if (opts.replayCache) return opts.replayCache;
    const db = env && env.AEGISTOR_D1;
    if (db && typeof db === 'object') {
      if (!d1Stores.has(db)) d1Stores.set(db, replayCacheFromStore(defaultReplayStore(env, now)));
      return d1Stores.get(db);
    }
    return replayCacheFromStore(memoryStore);
  };
  const mkStorage = (env) => {
    const raw = opts.storage ? opts.storage(env)
      : (env && env.AEGISTOR_D1) || (env && env.AEGISTOR_KV);
    if (!raw) throw new Error('no storage binding');
    return resolveStorage(raw);
  };

  return async function handle(request, env = {}, _ctx) {
    const url = new URL(request.url);
    if (!isApiPath(url.pathname)) {
      // No ASSETS binding on GET/HEAD: fall through to the API's own safe JSON 404 (no-store, API headers).
      const m = request.method.toUpperCase();
      if ((m !== 'GET' && m !== 'HEAD') || hasAssets(env)) return serveStatic(request, env, url);
    }
    const method = request.method.toUpperCase();
    let route = 'unknown';
    let device = null;
    let bytes = 0;
    // Actor classification: 'declared' (valid signature) | 'invalid-signature' | 'undeclared' | 'user'.
    // "undeclared" is NOT "human"; it is only 'user' when opts.isUser says so after authentication.
    let actorKind = 'undeclared';
    let actorId = null;
    let agent = null;
    let extraHeaders = {};
    let auditNote = {};
    let res;
    try {
      const matched = ROUTES.map(([re, tpl, m]) => [re.exec(url.pathname), tpl, m]).find(([x]) => x);
      if (!matched) throw new HttpError(404, 'not_found', 'Not found');
      const [mm, tpl, methods] = matched;
      route = tpl;
      const allowed = Object.keys(methods);

      // CORS: deny by default.
      const origin = request.headers.get('origin');
      let selfOrigin = url.origin;
      try { if (env.PUBLIC_URL) selfOrigin = new URL(env.PUBLIC_URL).origin; } catch { /* keep request origin */ }
      const cors = checkOrigin(origin, env, selfOrigin);
      if (cors.present && !cors.allowed) throw new HttpError(403, 'origin_denied', 'Origin not allowed');
      if (cors.present) extraHeaders = corsHeaders(origin, [...allowed, 'OPTIONS']);
      if (method === 'OPTIONS') {
        res = new Response(null, { status: 204, headers: { Allow: [...allowed, 'OPTIONS'].join(', ') } });
        return await finish();
      }
      if (!allowed.includes(method)) {
        extraHeaders = { ...extraHeaders, Allow: allowed.join(', ') };
        throw new HttpError(405, 'method_not_allowed', 'Method not allowed');
      }

      // Rate-limit hook (before auth, so brute force is throttled too).
      if (opts.rateLimit) {
        const r = await opts.rateLimit({ ip: request.headers.get('cf-connecting-ip'), route, method }, env);
        if (!r.allowed) {
          if (r.retryAfter) extraHeaders = { ...extraHeaders, 'Retry-After': String(r.retryAfter) };
          throw new HttpError(429, 'rate_limited', 'Too many requests');
        }
      }

      if (PUBLIC_TEMPLATES.has(tpl)) {
        // No bearer, no signature handling: the one-time code in the body is the credential. Failures are uniform 401s.
        const pctx = { request, env, storage: mkStorage(env), now, id: mm[1], addBytes: (n) => { bytes += n; } };
        res = await redeemPairing(pctx, replayFor(env));
        return await finish();
      }

      // Declared agents: requests carrying Signature headers must verify, or they are rejected (401).
      if (hasSignatureHeaders(request.headers)) {
        let cls;
        try {
          // Behind a proxy, request.url may differ from what the agent signed: PUBLIC_URL overrides the base.
          const target = publicTarget(env, url);
          const resolveKey = opts.resolveKey || createEnvKeyResolver(env, now);
          const rq = { method, url: target, headers: request.headers };
          if (BODY_METHODS.has(method)) {
            rq.body = await readBodyLimited(request.clone(), bodyMax(tpl, env)); // 413 if oversize
          }
          cls = await classifyRequestDetailed(rq, { resolveKey, replayCache: replayFor(env), now, requireContentDigest: true });
        } catch { cls = { classification: 'invalid-signature' }; } // misconfiguration: fail closed, no details
        if (cls.classification !== 'declared') {
          actorKind = 'invalid-signature';
          extraHeaders = { ...extraHeaders, 'WWW-Authenticate': 'Bearer' };
          throw new HttpError(401, 'unauthorized', 'Unauthorized');
        }
        actorKind = 'declared';
        agent = cls.agent;
        const h = await crypto.subtle.digest('SHA-256', TEXT.encode(`${agent.signatureAgent}\n${agent.keyid}`));
        actorId = `agent:${hex(h).slice(0, 16)}`;
      }

      const storage = mkStorage(env);
      const principal = await verify(request, env, { storage, now });
      if (!principal) {
        extraHeaders = { ...extraHeaders, 'WWW-Authenticate': 'Bearer' };
        throw new HttpError(401, 'unauthorized', 'Unauthorized');
      }
      device = principal.device;
      if (actorKind === 'undeclared') {
        try { if ((opts.isUser || defaultIsUser)(request, principal)) actorKind = 'user'; } catch { /* stays undeclared */ }
      }
      if (RANK[principal.scope] < RANK[methods[method]]) throw new HttpError(403, 'forbidden', 'Insufficient scope');

      // Human-only step-up. Every route MUST be declared in ROUTE_STEPUP; an undeclared route fails closed.
      const need = stepupForRoute(method, tpl);
      if (need === undefined) throw new Error('route has no step-up declaration');
      const human = principal.role === 'user' && !hasSignatureHeaders(request.headers) && actorKind !== 'declared';
      if (HUMAN_ONLY_TEMPLATES.has(tpl) && !human) {
        auditNote = { reason: 'human_required' };
        throw new HttpError(403, 'human_required', 'A signed-in human session is required');
      }
      // Bootstrap: the very first step-up credential can be enrolled without a step-up token (nothing to prove with yet).
      const bootstrap = tpl === '/v1/stepup/credential' && method === 'POST' && await noCredentials(storage);
      if (need !== null && !bootstrap) {
        const hint = { stepup: { action: need, hint: 'Confirm with your passkey, then retry with the X-Stepup-Token header' } };
        auditNote = { stepupAction: need };
        if (!human) {
          auditNote = { stepupAction: need, reason: 'human_required' };
          throw new HttpError(403, 'stepup_required', 'Human passkey confirmation required', hint);
        }
        let okStep = false;
        try { okStep = await verifyStepupToken(request.headers.get(STEPUP_HEADER), env, { now, principal, action: need }); } catch { okStep = false; }
        if (!okStep) {
          auditNote = { stepupAction: need, reason: 'stepup_missing_or_invalid' };
          throw new HttpError(403, 'stepup_required', 'Human passkey confirmation required', hint);
        }
      }

      const ctx = { request, env, storage, now, principal, id: mm[1], selfOrigin, human, actorKind, actorId, addBytes: (n) => { bytes += n; }, audit: (n) => { auditNote = { ...auditNote, ...n }; } };
      if (HUMAN_ONLY_TEMPLATES.has(tpl)) ctx.rpId = expectedRp(env, selfOrigin).rpId;
      res = await dispatch(tpl, method, ctx, replayFor(env));
    } catch (err) {
      if (err && typeof err.auditReason === 'string') auditNote = { ...auditNote, reason: err.auditReason };
      res = errorResponse(err);
    }
    return finish();

    async function finish() {
      const out = withHeaders(res, extraHeaders);
      if (opts.audit) {
        try {
          // Metadata only: never bodies, ids, or tokens. Route is the template.
          opts.audit({
            ts: now(), device, route, method, status: out.status, bytes,
            actorKind, op: opForRoute(method, route), ...auditNote, agent: agent ? { signatureAgent: agent.signatureAgent, keyid: agent.keyid } : null,
          });
        } catch { /* audit must never break a request */ }
      }
      if (opts.anomaly) {
        try {
          const op = opForRoute(method, route);
          const id = actorId || (device && ID_OK.test(device) ? `dev:${device}` : 'anon');
          if (op && ID_OK.test(id)) {
            const outcome = out.status < 400 ? 'ok' : (out.status === 401 || out.status === 403 || out.status === 429) ? 'denied' : 'error';
            const ev = { ts: now(), layer: 'edge', actor: { kind: actorKind === 'user' ? 'human' : 'agent', id }, op, outcome };
            if (device && ID_OK.test(device)) ev.deviceId = device;
            opts.anomaly(ev);
          }
        } catch { /* anomaly path must never break a request */ }
      }
      return out;
    }
  };
}

async function dispatch(tpl, method, c, replay) {
  switch (`${method} ${tpl}`) {
    case 'GET /v1/state': return getState(c);
    case 'PUT /v1/state': return putState(c);
    case 'GET /v1/history': return getHistory(c);
    case 'PUT /v1/files/:id': return putFile(c);
    case 'GET /v1/files/:id': return getFile(c);
    case 'DELETE /v1/files/:id': return delFile(c);
    case 'GET /v1/devices': return listDevices(c);
    case 'PUT /v1/devices/:id': return putDevice(c);
    case 'DELETE /v1/devices/:id': return delDevice(c);
    case 'POST /v1/pair': return createPairing(c);
    case 'POST /v1/stepup/credential': return enrollCredential(c);
    case 'GET /v1/stepup/credential': return listCredentials(c);
    case 'DELETE /v1/stepup/credential/:id': return deleteCredential(c);
    case 'POST /v1/stepup/challenge': return issueChallenge(c);
    case 'POST /v1/stepup/verify': return verifyAssertion(c, replay);
    case 'POST /v1/stepup/consume': return consumeStepup(c, replay);
    case 'POST /v1/inbox': return postInbox(c);
    case 'GET /v1/inbox': return listInbox(c);
    case 'DELETE /v1/inbox/:id': return deleteInbox(c);
    default: throw new HttpError(404, 'not_found', 'Not found');
  }
}

async function getState({ storage, addBytes }) {
  const e = await storage.get('state');
  if (!e) throw new HttpError(404, 'not_found', 'No state yet');
  addBytes(e.size);
  return new Response(/** @type {string} */ (e.value), {
    headers: { 'Content-Type': 'application/json; charset=utf-8', ETag: etag(e.rev) },
  });
}

function parseIfMatch(request) {
  const h = request.headers.get('if-match');
  if (h === null) throw new HttpError(428, 'precondition_required', 'If-Match header required');
  const m = /^\s*(?:W\/)?"?(\d{1,15})"?\s*$/.exec(h);
  if (!m) throw new HttpError(400, 'bad_if_match', 'Malformed If-Match');
  return Number(m[1]);
}

async function putState({ request, env, storage, now, addBytes }) {
  const ifMatch = parseIfMatch(request);
  const body = await readBodyLimited(request, num(env.MAX_STATE_BYTES, 5 * 1024 * 1024));
  addBytes(body.byteLength);
  let parsed;
  try { parsed = JSON.parse(DEC.decode(body)); } catch { throw new HttpError(422, 'invalid_envelope', 'Invalid envelope'); }
  if (!isEnvelope(parsed)) throw new HttpError(422, 'invalid_envelope', 'Invalid envelope');
  const text = JSON.stringify(parsed); // canonical re-serialisation of the 4 validated fields

  const cur = await storage.get('state');
  const curRev = cur ? cur.rev : 0;
  if (ifMatch !== curRev) throw new HttpError(409, 'conflict', 'Revision conflict', { rev: curRev });
  const r = await storage.put('state', text, { expectedRev: cur ? curRev : null });
  if (!r.ok) throw new HttpError(409, 'conflict', 'Revision conflict', { rev: r.rev ?? 0 });

  // Append-only history: written with an explicit result check and retried; a persistent failure
  // fails the request (503) rather than leaving state without its history entry silently.
  const record = JSON.stringify({ at: now(), envelope: parsed });
  let wrote = false;
  for (let i = 0; i < 3 && !wrote; i++) {
    try { wrote = (await storage.put(histKey(r.rev), record)).ok === true; } catch { wrote = false; }
  }
  if (!wrote) throw new HttpError(503, 'history_write_failed', 'History write failed; state was committed', { rev: r.rev });
  // Pruning is best effort (the next write prunes again); it never affects the committed state.
  try {
    const limit = num(env.HISTORY_LIMIT, 50);
    const hist = await storage.list('hist/');
    for (const h of hist.slice(0, Math.max(0, hist.length - limit))) await storage.delete(h.key);
  } catch { /* retried on next write */ }

  return json({ rev: r.rev }, 200, { ETag: etag(r.rev) });
}

async function getHistory({ storage }) {
  const hist = await storage.list('hist/');
  const out = [];
  for (const h of hist) {
    const e = await storage.get(h.key);
    let at = null;
    try { at = JSON.parse(/** @type {string} */ (e.value)).at; } catch { /* leave null */ }
    out.push({ rev: Number(h.key.slice(5)), size: h.size, at });
  }
  return json({ revisions: out.reverse() });
}

function fileId(c) {
  // Raw, undecoded segment: any '%', '.', '/' fails the strict regex.
  if (!FILE_ID_RE.test(c.id)) throw new HttpError(400, 'invalid_id', 'Invalid id');
  return c.id;
}

/** Optional per-file If-Match: undefined when absent, null for "0" (must not exist), else the revision. */
function optionalIfMatch(request, env) {
  const h = request.headers.get('if-match');
  if (h === null) {
    if (env.REQUIRE_FILE_IF_MATCH === '1') throw new HttpError(428, 'precondition_required', 'If-Match header required');
    return undefined;
  }
  const rev = parseIfMatch(request);
  return rev === 0 ? null : rev;
}

async function putFile(c) {
  const id = fileId(c);
  const expectedRev = optionalIfMatch(c.request, c.env);
  const body = await readBodyLimited(c.request, num(c.env.MAX_FILE_BYTES, 10 * 1024 * 1024));
  if (body.byteLength === 0) throw new HttpError(422, 'empty_body', 'Empty body');
  c.addBytes(body.byteLength);
  const key = `files/${id}`;
  // Quotas (count and total bytes, replaced file excluded). Not atomic on KV; see README.
  const files = await c.storage.list('files/');
  const others = files.filter((f) => f.key !== key);
  const maxFiles = num(c.env.MAX_FILES, 10000);
  const maxTotal = num(c.env.MAX_TOTAL_FILE_BYTES, 1024 * 1024 * 1024);
  if (others.length >= maxFiles && others.length === files.length) throw new HttpError(413, 'quota_exceeded', 'File count limit reached');
  if (others.reduce((n, f) => n + f.size, 0) + body.byteLength > maxTotal) throw new HttpError(413, 'quota_exceeded', 'Storage limit reached');
  const r = await c.storage.put(key, body, expectedRev === undefined ? {} : { expectedRev });
  if (!r.ok) throw new HttpError(409, 'conflict', 'Revision conflict', { rev: r.rev ?? 0 });
  return json({ rev: r.rev, size: body.byteLength }, 200, { ETag: etag(r.rev) });
}

async function getFile(c) {
  const e = await c.storage.get(`files/${fileId(c)}`);
  if (!e) throw new HttpError(404, 'not_found', 'Not found');
  const bytes = typeof e.value === 'string' ? TEXT.encode(e.value) : e.value;
  c.addBytes(bytes.byteLength);
  return new Response(bytes, {
    headers: { 'Content-Type': 'application/octet-stream', 'Content-Disposition': 'attachment', ETag: etag(e.rev) },
  });
}

async function delFile(c) {
  const key = `files/${fileId(c)}`;
  const expectedRev = optionalIfMatch(c.request, c.env);
  if (expectedRev !== undefined) {
    const cur = await c.storage.get(key);
    if (!cur) throw new HttpError(expectedRev === null ? 409 : 404, expectedRev === null ? 'conflict' : 'not_found', expectedRev === null ? 'Revision conflict' : 'Not found');
    if (expectedRev === null || cur.rev !== expectedRev) throw new HttpError(409, 'conflict', 'Revision conflict', { rev: cur.rev });
    if (!(await c.storage.delete(key, { expectedRev }))) throw new HttpError(409, 'conflict', 'Revision conflict');
    return new Response(null, { status: 204 });
  }
  const ok = await c.storage.delete(key);
  if (!ok) throw new HttpError(404, 'not_found', 'Not found');
  return new Response(null, { status: 204 });
}

async function listDevices({ storage, principal }) {
  // Full list (every device's wrapped blob) is admin only; other scopes see only their own entry.
  const keys = principal.scope === 'admin'
    ? (await storage.list('dev/')).map((i) => i.key)
    : [`dev/${principal.device}`];
  const out = [];
  for (const key of keys) {
    const e = await storage.get(key);
    if (!e) continue;
    const d = JSON.parse(/** @type {string} */ (e.value));
    out.push({ id: key.slice(4), label: d.label, wrapped: d.wrapped, updated: d.updated });
  }
  return json({ devices: out });
}

function deviceId(c) {
  if (!DEVICE_ID_RE.test(c.id)) throw new HttpError(400, 'invalid_id', 'Invalid id');
  return c.id;
}

async function putDevice(c) {
  const id = deviceId(c);
  const body = await readBodyLimited(c.request, 16 * 1024);
  c.addBytes(body.byteLength);
  let d;
  try { d = JSON.parse(DEC.decode(body)); } catch { throw new HttpError(422, 'invalid_device', 'Invalid device record'); }
  if (!isDeviceRecord(d)) throw new HttpError(422, 'invalid_device', 'Invalid device record');
  // The revoked check happens inside the adapter operation (atomic on D1 / memory).
  const r = await c.storage.putDevice(id, JSON.stringify({ label: d.label, wrapped: d.wrapped, updated: c.now() }));
  if (!r.ok) throw new HttpError(409, 'revoked', 'Device id was revoked; use a new id');
  return json({ id, rev: r.rev }, 200);
}

async function delDevice(c) {
  const id = deviceId(c);
  // Revocation marker first: tokens for this device stop verifying immediately.
  // The adapter writes the marker BEFORE deleting the record, so a racing putDevice cannot resurrect it.
  const had = await c.storage.revokeDevice(id, c.now());
  return json({ revoked: true, existed: had });
}

/**
 * Default rate limiting: ONLY when a Workers Rate Limiting binding named REDEEM_LIMITER is configured (see wrangler.toml.example),
 * POST /v1/pair/redeem is limited per client IP. No binding = no limit (nothing else is throttled by default). A limiter error
 * fails OPEN (availability over throttling; the 256-bit codes are not guessable either way).
 */
export async function defaultRateLimit({ ip, route }, env) {
  const lim = env && env.REDEEM_LIMITER;
  if (route !== '/v1/pair/redeem' || !lim || typeof lim.limit !== 'function') return { allowed: true };
  try {
    const r = await lim.limit({ key: `redeem:${ip || 'unknown'}` });
    return r && r.success === false ? { allowed: false, retryAfter: 60 } : { allowed: true };
  } catch { return { allowed: true }; }
}

const defaultHandler = createHandler({ rateLimit: defaultRateLimit });

export default {
  /** @param {Request} request @param {any} env @param {any} ctx */
  fetch: (request, env, ctx) => defaultHandler(request, env, ctx),
};
