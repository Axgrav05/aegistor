import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { parseWorkerOrigin, buildCsp, readWorkerOrigin, WORKER_PLACEHOLDER } from '../src/config.js';
import { createAutoLock } from '../src/autolock.js';
import { fakeTimers } from './helpers.js';

// ---- config ----
test('parseWorkerOrigin accepts https origins and loopback http only', () => {
  assert.equal(parseWorkerOrigin('https://a.example.workers.dev'), 'https://a.example.workers.dev');
  assert.equal(parseWorkerOrigin('https://a.example/'), 'https://a.example');
  assert.equal(parseWorkerOrigin('http://localhost:8787'), 'http://localhost:8787');
  for (const bad of ['http://evil.example', 'https://a.example/path', 'https://u:p@a.example', 'https://a.example?x=1', 'ftp://a', '*', "https://a.example; script-src *", '', null, 5, "https://a.example' 'unsafe-inline"]) {
    assert.equal(parseWorkerOrigin(bad), null, String(bad));
  }
});

test('buildCsp: strict, no inline/eval, worker origin only in connect-src', () => {
  const csp = buildCsp('https://w.example');
  assert.match(csp, /default-src 'none'/);
  assert.match(csp, /script-src 'self'(;|$)/);
  assert.match(csp, /connect-src 'self' https:\/\/w\.example;/);
  assert.doesNotMatch(csp, /unsafe-|\*|data:/);
  assert.doesNotMatch(buildCsp(), /https?:\/\//);
  assert.throws(() => buildCsp('https://w.example/x'));
});

test('buildCsp: the loopback link entry is opt-in, narrow, and the only wildcard', () => {
  assert.doesNotMatch(buildCsp('https://w.example'), /127\.0\.0\.1|ws:/);
  const csp = buildCsp('https://w.example', { loopbackLink: true });
  assert.match(csp, /connect-src 'self' https:\/\/w\.example ws:\/\/127\.0\.0\.1:\*;/);
  assert.deepEqual(csp.match(/\*/g), ['*']);
  assert.doesNotMatch(csp, /unsafe-|data:|localhost/);
  assert.match(buildCsp(null, { loopbackLink: true }), /connect-src 'self' ws:\/\/127\.0\.0\.1:\*;/);
});

test('readWorkerOrigin ignores unreplaced placeholder and junk', () => {
  const doc = (c) => ({ querySelector: () => ({ content: c }) });
  assert.equal(readWorkerOrigin(doc(WORKER_PLACEHOLDER)), null);
  assert.equal(readWorkerOrigin(doc('javascript:alert(1)')), null);
  assert.equal(readWorkerOrigin(doc('https://w.example')), 'https://w.example');
  assert.equal(readWorkerOrigin({ querySelector: () => null }), null);
});

test('index.html: no inline script/handlers/style, no remote origins besides the placeholder', () => {
  const html = readFileSync(new URL('../index.html', import.meta.url), 'utf8');
  assert.doesNotMatch(html, /<script(?![^>]*\bsrc=)/i);
  assert.doesNotMatch(html, /\son[a-z]+\s*=/i);
  assert.doesNotMatch(html, /<style|style=/i);
  assert.doesNotMatch(html, /unsafe-inline|unsafe-eval/);
  assert.match(html, /Content-Security-Policy/);
  const origins = html.match(/https?:\/\/[^\s"'<>;]+/g) ?? [];
  assert.deepEqual(origins, []);
  assert.ok(html.includes(WORKER_PLACEHOLDER));
});

// ---- autolock ----
test('autolock fires after idle timeout and runs onLock once', () => {
  const t = fakeTimers(); const calls = [];
  const a = createAutoLock({ timeoutMs: 1000, onLock: (r) => calls.push(r), ...t });
  a.start(); t.advance(999); assert.deepEqual(calls, []);
  t.advance(1); assert.deepEqual(calls, ['idle']);
  t.advance(5000); assert.equal(calls.length, 1);
  assert.equal(a.running, false);
});

test('autolock touch resets the countdown; touch after lock does not re-arm', () => {
  const t = fakeTimers(); const calls = [];
  const a = createAutoLock({ timeoutMs: 1000, onLock: (r) => calls.push(r), ...t });
  a.start(); t.advance(800); a.touch(); t.advance(800); assert.equal(calls.length, 0);
  t.advance(200); assert.equal(calls.length, 1);
  a.touch(); assert.equal(t.pending, 0);
});

test('autolock manual lock and stop', () => {
  const t = fakeTimers(); const calls = [];
  const a = createAutoLock({ timeoutMs: 1000, onLock: (r) => calls.push(r), ...t });
  a.start(); a.lock('hidden'); assert.deepEqual(calls, ['hidden']); assert.equal(t.pending, 0);
  a.lock(); assert.equal(calls.length, 1);
  a.start(); a.stop(); t.advance(5000); assert.equal(calls.length, 1);
  assert.throws(() => createAutoLock({ timeoutMs: 0, onLock() {} }), RangeError);
});
