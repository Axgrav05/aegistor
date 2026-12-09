#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Tiny local dev server: node `http` only, bound to 127.0.0.1, GET/HEAD only, strict path allowlist.
// Serves the repo root so the app's relative imports of ../../../packages/*/src work in the browser.
// Usage: WORKER_ORIGIN=https://example.workers.dev PORT=8080 node scripts/serve.js
import http from 'node:http';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { buildCsp, parseWorkerOrigin, WORKER_PLACEHOLDER, LINK_PLACEHOLDER, LINK_SRC } from '../src/config.js';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');
const HOST = '127.0.0.1';
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8' };
const ALLOWED = [
  /^\/apps\/web\/(index\.html|styles\.css)$/,
  /^\/apps\/web\/src\/[A-Za-z0-9_-]+\.js$/,
  /^\/packages\/(crypto-core|recovery|passkey-unlock|sync-client|receipts|agent-policy|agent-identity|inbox|mcp-bridge)\/src\/[A-Za-z0-9_-]+\.js$/,
  /^\/packages\/bridge-link\/src\/(tab|session)\.js$/, // the browser half only; the Node proxy and server are never served
  /^\/packages\/anomaly-engine\/src\/operations\.js$/, // mcp-bridge reads the operation table
];

/** @returns {string|null} repo-relative file path for an allowed URL path, else null */
export function resolveAllowed(urlPath) {
  if (urlPath === '/') urlPath = '/apps/web/index.html';
  if (!ALLOWED.some((re) => re.test(urlPath))) return null;
  return urlPath.slice(1);
}

/** @param {{workerOrigin?: string|null, root?: string}} [o] */
export function createDevServer({ workerOrigin = null, root = REPO_ROOT, loopbackLink = false } = {}) {
  const origin = workerOrigin == null ? null : parseWorkerOrigin(workerOrigin);
  if (workerOrigin != null && origin === null) throw new Error('invalid WORKER_ORIGIN (need https origin, or http on loopback)');
  const csp = buildCsp(origin, { loopbackLink });
  const baseHeaders = {
    'Content-Security-Policy': csp, 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer',
    'Cross-Origin-Opener-Policy': 'same-origin', 'Cache-Control': 'no-store',
    'Permissions-Policy': 'publickey-credentials-get=(self), publickey-credentials-create=(self), camera=(), microphone=(), geolocation=()',
  };
  return http.createServer(async (req, res) => {
    const send = (status, body, extra = {}) => { res.writeHead(status, { ...baseHeaders, 'Content-Type': 'text/plain; charset=utf-8', ...extra }); res.end(req.method === 'HEAD' ? undefined : body); };
    if (req.method !== 'GET' && req.method !== 'HEAD') return send(405, 'method not allowed', { Allow: 'GET, HEAD' });
    let pathname;
    try { pathname = new URL(req.url, `http://${HOST}`).pathname; } catch { return send(400, 'bad request'); }
    const rel = resolveAllowed(pathname);
    if (rel === null) return send(404, 'not found');
    try {
      let body = await readFile(path.join(root, rel), 'utf8');
      if (rel.endsWith('index.html')) body = body.split(` ${LINK_PLACEHOLDER}`).join(loopbackLink ? ` ${LINK_SRC}` : '').split(WORKER_PLACEHOLDER).join(origin ?? '');
      return send(200, body, { 'Content-Type': TYPES[path.extname(rel)] });
    } catch { return send(404, 'not found'); }
  });
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const port = Number(process.env.PORT ?? 8080);
  const server = createDevServer({ workerOrigin: process.env.WORKER_ORIGIN || null, loopbackLink: process.env.LOOPBACK_LINK === '1' });
  server.listen(port, HOST, () => console.log(`aegistor web dev server: http://localhost:${port}/ (bound to ${HOST})`));
}
