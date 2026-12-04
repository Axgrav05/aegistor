// SPDX-License-Identifier: Apache-2.0
import test from 'node:test';
import assert from 'node:assert/strict';
import { setup, BASE } from './helpers.js';
import { STATIC_CSP } from '../src/static.js';

function fakeAssets(files = {}) {
  const seen = [];
  return {
    seen,
    fetch: async (req) => {
      seen.push(req.method + ' ' + new URL(req.url).pathname);
      const p = new URL(req.url).pathname;
      const f = files[p === '/' ? '/index.html' : p];
      if (!f) return new Response('nope', { status: 404 });
      return new Response(f.body, { status: 200, headers: { 'content-type': f.type, 'cache-control': 'public, max-age=31536000' } });
    },
  };
}
const FILES = {
  '/index.html': { body: '<html></html>', type: 'text/html' },
  '/sw.js': { body: 'x', type: 'text/javascript' },
  '/manifest.webmanifest': { body: '{}', type: 'application/manifest+json' },
  '/app.js': { body: 'y', type: 'text/javascript' },
};
const get = (s, assets, path, method = 'GET') => s.handle(new Request(BASE + path, { method }), { ...s.env, ASSETS: assets });

test('static: security headers on every response, CSP is same-origin strict', async () => {
  const s = setup();
  const a = fakeAssets(FILES);
  for (const p of ['/', '/index.html', '/app.js', '/missing.js']) {
    const r = await get(s, a, p);
    assert.equal(r.headers.get('content-security-policy'), STATIC_CSP, p);
    assert.equal(r.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(r.headers.get('referrer-policy'), 'no-referrer');
    assert.equal(r.headers.get('x-frame-options'), 'DENY');
    assert.equal(r.headers.get('cross-origin-opener-policy'), 'same-origin');
    assert.match(r.headers.get('permissions-policy'), /publickey-credentials-get=\(self\).*publickey-credentials-create=\(self\)/);
    assert.match(r.headers.get('strict-transport-security'), /max-age=\d+/);
  }
  assert.match(STATIC_CSP, /frame-ancestors 'none'/);
  assert.match(STATIC_CSP, /connect-src 'self'(;|$)/);
  assert.ok(!STATIC_CSP.includes('__WORKER_ORIGIN__') && !/unsafe/.test(STATIC_CSP));
  assert.equal((await get(s, a, '/missing.js')).status, 404);
});

test('static: no-cache for index/sw/manifest only; body preserved', async () => {
  const s = setup();
  const a = fakeAssets(FILES);
  for (const p of ['/', '/index.html', '/sw.js', '/manifest.webmanifest']) {
    assert.equal((await get(s, a, p)).headers.get('cache-control'), 'no-cache', p);
  }
  const r = await get(s, a, '/app.js');
  assert.equal(r.headers.get('cache-control'), 'public, max-age=31536000');
  assert.equal(await r.text(), 'y');
  assert.equal(r.headers.get('content-type'), 'text/javascript');
});

test('static: HEAD works with no body; other methods 405', async () => {
  const s = setup();
  const a = fakeAssets(FILES);
  const h = await get(s, a, '/app.js', 'HEAD');
  assert.equal(h.status, 200);
  assert.equal(await h.text(), '');
  assert.ok(h.headers.get('content-security-policy'));
  for (const m of ['POST', 'PUT', 'DELETE', 'PATCH']) {
    const r = await get(s, a, '/app.js', m);
    assert.equal(r.status, 405, m);
    assert.equal(r.headers.get('allow'), 'GET, HEAD');
    assert.ok(r.headers.get('x-content-type-options'));
  }
  assert.equal(a.seen.filter((x) => !x.startsWith('HEAD')).length, 0);
});

test('static: missing ASSETS binding returns 404 safely', async () => {
  const s = setup();
  const r = await s.handle(new Request(BASE + '/'), s.env);
  assert.equal(r.status, 404);
  assert.equal((await r.json()).error.code, 'not_found');
  assert.equal(r.headers.get('cache-control'), 'no-store');
  assert.equal((await s.handle(new Request(BASE + '/', { method: 'POST' }), s.env)).status, 405);
  const r2 = await s.handle(new Request(BASE + '/'), { ...s.env, ASSETS: {} });
  assert.equal(r2.status, 404);
  const r3 = await s.handle(new Request(BASE + '/'), { ...s.env, ASSETS: { fetch: async () => { throw new Error('boom'); } } });
  assert.equal(r3.status, 404);
});

test('static: /v1 never shadowed by assets; API responses unchanged', async () => {
  const s = setup();
  const a = fakeAssets({ ...FILES, '/v1/state': { body: 'LEAK', type: 'text/html' }, '/v1': { body: 'LEAK', type: 'text/html' } });
  const env = { ...s.env, ASSETS: a };
  const tok = await s.token();
  const r = await s.handle(new Request(BASE + '/v1/state', { headers: { authorization: `Bearer ${tok}` } }), env);
  assert.equal(r.status, 404);
  assert.equal((await r.json()).error.code, 'not_found');
  assert.notEqual(r.headers.get('content-security-policy'), STATIC_CSP);
  for (const p of ['/v1', '/v1/', '/v1/unknown', '/V1/state', '/%76%31/state', '/v1%2fstate']) {
    const x = await s.handle(new Request(BASE + p), env);
    assert.ok(!(await x.text()).includes('LEAK'), p);
  }
  assert.equal(a.seen.length, 0);
  // POST under /v1 with unknown route is still the API's JSON 404, not a static 405.
  const pst = await s.handle(new Request(BASE + '/v1/nothing', { method: 'POST' }), env);
  assert.equal(pst.status, 404);
  // Unauthenticated API call is still 401 JSON.
  const un = await s.handle(new Request(BASE + '/v1/state'), env);
  assert.equal(un.status, 401);
});

test('static: path traversal attempts do not reach the asset binding', async () => {
  const s = setup();
  const a = fakeAssets(FILES);
  for (const p of ['/..%2f..%2fetc/passwd', '/a/..%2fapp.js', '/%252e%252e/x', '/a%5cb', '/a%00b', '/%E0%A4%A']) {
    const r = await get(s, a, p);
    assert.equal(r.status, 404, p);
    assert.ok(r.headers.get('content-security-policy'), p);
  }
  assert.equal(a.seen.length, 0);
});
