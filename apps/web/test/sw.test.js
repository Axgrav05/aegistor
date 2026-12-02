import test from 'node:test';
import assert from 'node:assert/strict';
import { precacheList, decideFetch, shouldCache, cachesToDelete, cacheNameFor, CACHE_PREFIX } from '../sw/sw-core.js';
import { registerServiceWorker, showUpdatePrompt } from '../src/sw-register.js';

const O = 'https://app.example';
const set = new Set(precacheList(['index.html', 'src/app.js', 'sw.js', 'v1/leak.js']));
const req = (url, extra = {}) => ({ method: 'GET', url, mode: 'no-cors', ...extra });

test('precacheList: normalised, sorted, no sw.js or /v1', () => {
  assert.deepEqual(precacheList(['src/app.js', '/index.html', 'sw.js', 'v1/x']), ['/', '/index.html', '/src/app.js']);
});

test('decideFetch: /v1 always bypassed, any method, even if listed', () => {
  for (const p of ['/v1', '/v1/state', '/v1/files/abc']) {
    assert.equal(decideFetch(req(O + p), O, new Set([p])).action, 'bypass');
    assert.equal(decideFetch(req(O + p, { mode: 'navigate' }), O, set).action, 'bypass');
  }
  assert.equal(decideFetch(req(O + '/v10/x'), O, set).action, 'bypass'); // not in set
});

test('decideFetch: cache-first only for same-origin GET of precached paths', () => {
  assert.deepEqual(decideFetch(req(O + '/src/app.js'), O, set), { action: 'cache-first', key: '/src/app.js' });
  assert.deepEqual(decideFetch(req(O + '/anything', { mode: 'navigate' }), O, set), { action: 'cache-first', key: '/' });
  assert.equal(decideFetch(req(O + '/src/app.js', { method: 'POST' }), O, set).action, 'bypass');
  assert.equal(decideFetch(req('https://evil.example/src/app.js'), O, set).action, 'bypass');
  assert.equal(decideFetch(req(O + '/src/app.js?x=1'), O, set).action, 'bypass');
  assert.equal(decideFetch(req(O + '/unknown.json'), O, set).action, 'bypass');
  assert.equal(decideFetch(req('not a url'), O, set).action, 'bypass');
});

test('shouldCache: 200 basic only', () => {
  assert.equal(shouldCache({ status: 200, type: 'basic' }), true);
  for (const r of [{ status: 404, type: 'basic' }, { status: 206, type: 'basic' }, { status: 301, type: 'basic' }, { status: 200, type: 'opaque' }, { status: 200, type: 'cors' }, null]) assert.equal(shouldCache(r), false);
});

test('cachesToDelete: old own caches only', () => {
  const cur = cacheNameFor('new');
  assert.deepEqual(cachesToDelete([cacheNameFor('old'), cur, 'other-app', CACHE_PREFIX + 'older'], cur), [cacheNameFor('old'), CACHE_PREFIX + 'older']);
});

function mockNav({ controller = true, waiting = null } = {}) {
  const swl = {}, reg = { waiting, installing: null, l: {}, addEventListener(t, f) { this.l[t] = f; } };
  const sw = { controller: controller ? {} : null, register: async (u, o) => { sw.args = [u, o]; return reg; }, addEventListener: (t, f) => { swl[t] = f; } };
  return { navigator: { serviceWorker: sw }, sw, reg, swl };
}

test('register: unsupported / failing registration returns null', async () => {
  assert.equal(await registerServiceWorker({ navigator: {} }), null);
  assert.equal(await registerServiceWorker({ navigator: { serviceWorker: { register: async () => { throw new Error('x'); } } } }), null);
});

test('register: update offered for waiting/installed worker only when already controlled; accept posts SKIP_WAITING; reload once', async () => {
  const msgs = []; const worker = { postMessage: (m) => msgs.push(m) };
  let offers = 0, accept, reloads = 0;
  const m = mockNav({ waiting: worker });
  await registerServiceWorker({ navigator: m.navigator, onUpdate: (a) => { offers++; accept = a; }, reload: () => reloads++ });
  assert.equal(offers, 1); assert.deepEqual(m.sw.args, ['/sw.js', { scope: '/' }]);
  accept(); assert.deepEqual(msgs, [{ type: 'SKIP_WAITING' }]);
  m.swl.controllerchange(); m.swl.controllerchange(); assert.equal(reloads, 1);

  // updatefound path
  const m2 = mockNav(); let o2 = 0; const w = { state: 'installing', postMessage() {}, l: {}, addEventListener(t, f) { this.l[t] = f; } };
  await registerServiceWorker({ navigator: m2.navigator, onUpdate: () => o2++ });
  m2.reg.installing = w; m2.reg.l.updatefound(); w.state = 'installed'; w.l.statechange(); assert.equal(o2, 1);

  // first install (no controller): no prompt
  const m3 = mockNav({ controller: false, waiting: worker }); let o3 = 0;
  await registerServiceWorker({ navigator: m3.navigator, onUpdate: () => o3++ });
  assert.equal(o3, 0);
});

test('showUpdatePrompt: textContent only, accept and dismiss work', () => {
  const mk = (tag) => ({ tag, children: [], listeners: {}, attrs: {}, textContent: '', _html: undefined,
    set innerHTML(v) { throw new Error('innerHTML used'); }, setAttribute(k, v) { this.attrs[k] = v; },
    addEventListener(t, f) { this.listeners[t] = f; }, append(...c) { this.children.push(...c); }, remove() { this.removed = true; } });
  const body = mk('body'); const doc = { body, createElement: mk };
  let accepted = 0;
  const bar = showUpdatePrompt(doc, () => accepted++);
  assert.equal(body.children[0], bar);
  const [msg, yes, no] = bar.children;
  assert.match(msg.textContent, /new version/);
  yes.listeners.click(); assert.equal(accepted, 1);
  no.listeners.click(); assert.equal(bar.removed, true);
});
