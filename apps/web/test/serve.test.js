import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { createDevServer, resolveAllowed } from '../scripts/serve.js';

function listen(opts) {
  const server = createDevServer(opts);
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server)));
}
const req = (server, path, method = 'GET') => new Promise((resolve, reject) => {
  const r = http.request({ host: '127.0.0.1', port: server.address().port, path, method }, (res) => {
    let body = ''; res.setEncoding('utf8'); res.on('data', (c) => { body += c; }); res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body }));
  });
  r.on('error', reject); r.end();
});

test('resolveAllowed: allowlist only, no traversal or other repo files', () => {
  assert.equal(resolveAllowed('/'), 'apps/web/index.html');
  assert.equal(resolveAllowed('/packages/crypto-core/src/index.js'), 'packages/crypto-core/src/index.js');
  assert.equal(resolveAllowed('/apps/web/src/app.js'), 'apps/web/src/app.js');
  assert.equal(resolveAllowed('/packages/agent-policy/src/index.js'), 'packages/agent-policy/src/index.js'); // agents.js imports it
  assert.equal(resolveAllowed('/packages/agent-identity/src/key.js'), 'packages/agent-identity/src/key.js'); // agents.js imports it
  assert.equal(resolveAllowed('/packages/inbox/src/index.js'), 'packages/inbox/src/index.js'); // inbox.js imports it
  assert.equal(resolveAllowed('/packages/mcp-bridge/src/server.js'), 'packages/mcp-bridge/src/server.js'); // link.js imports the bridge
  assert.equal(resolveAllowed('/packages/bridge-link/src/tab.js'), 'packages/bridge-link/src/tab.js');
  assert.equal(resolveAllowed('/packages/anomaly-engine/src/operations.js'), 'packages/anomaly-engine/src/operations.js');
  for (const bad of ['/SECURITY.md', '/.docs/11-review-log.md', '/apps/web/package.json', '/apps/web/test/helpers.js', '/apps/web/src/../../../SECURITY.md',
    '/packages/crypto-core/package.json', '/packages/agent-policy/package.json', '/packages/anomaly-engine/src/index.js', '/packages/bridge-link/src/ws.js', '/packages/bridge-link/src/proxy.js', '/packages/bridge-link/src/cli.js', '/apps/worker/src/index.js', '/packages/receipts/src/%2e%2e/x.js', '/apps/web/src/a.js/']) {
    assert.equal(resolveAllowed(bad), null, bad);
  }
});

test('server binds to 127.0.0.1 only', async () => {
  const s = await listen();
  assert.equal(s.address().address, '127.0.0.1');
  s.close();
});

test('serves index with CSP header, placeholder removed when no worker configured', async () => {
  const s = await listen();
  const r = await req(s, '/');
  assert.equal(r.status, 200);
  assert.match(r.headers['content-type'], /text\/html/);
  assert.match(r.headers['content-security-policy'], /connect-src 'self'(;|$)/);
  assert.match(r.headers['content-security-policy'], /frame-ancestors 'none'/);
  assert.equal(r.headers['x-content-type-options'], 'nosniff');
  assert.ok(!r.body.includes('__WORKER_ORIGIN__'));
  s.close();
});

test('worker origin is injected into connect-src and the meta tag; invalid origin refused at startup', async () => {
  const s = await listen({ workerOrigin: 'https://w.example' });
  const r = await req(s, '/apps/web/index.html');
  assert.match(r.headers['content-security-policy'], /connect-src 'self' https:\/\/w\.example;/);
  assert.match(r.body, /connect-src 'self' https:\/\/w\.example;/);
  assert.match(r.body, /name="aegistor-worker-origin" content="https:\/\/w\.example"/);
  s.close();
  assert.throws(() => createDevServer({ workerOrigin: 'http://evil.example' }));
});

test('serves JS modules from packages; 404 for disallowed; 405 for POST', async () => {
  const s = await listen();
  const js = await req(s, '/packages/receipts/src/index.js');
  assert.equal(js.status, 200);
  assert.match(js.headers['content-type'], /javascript/);
  assert.equal((await req(s, '/SECURITY.md')).status, 404);
  assert.equal((await req(s, '/apps/web/src/../../../SECURITY.md')).status, 404);
  assert.equal((await req(s, '/', 'POST')).status, 405);
  assert.equal((await req(s, '/', 'HEAD')).status, 200);
  s.close();
});

test('loopback agent link: CSP entry only when switched on, in the header and the meta tag alike', async () => {
  for (const [on, expect] of [[false, false], [true, true]]) {
    const s = await listen({ workerOrigin: 'https://w.example', loopbackLink: on });
    const r = await req(s, '/');
    s.close();
    assert.equal(/ws:\/\/127\.0\.0\.1:\*/.test(r.headers['content-security-policy']), expect);
    assert.equal(/ws:\/\/127\.0\.0\.1:\*/.test(r.body), expect);
    assert.ok(!r.body.includes('__LINK_SRC__') && !r.body.includes('__WORKER_ORIGIN__'));
    assert.match(r.body, /connect-src 'self'( ws:\/\/127\.0\.0\.1:\*)? https:\/\/w\.example;/);
  }
});
