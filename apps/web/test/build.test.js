import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import vm from 'node:vm';
import { build, findImports, hashFiles } from '../scripts/build.js';
import { makePng } from '../scripts/icons.js';

let out;
const dirs = [];
async function fresh() { const d = await mkdtemp(path.join(tmpdir(), 'aeg-dist-')); dirs.push(d); return build({ outDir: d }); }
test.after(async () => { for (const d of dirs) await rm(d, { recursive: true, force: true }); });

test('build: every relative import in dist resolves to a file inside dist', async () => {
  const r = await fresh();
  const js = r.files.filter((f) => f.endsWith('.js') && f !== 'sw.js');
  assert.ok(js.length > 10);
  for (const f of js) {
    const src = await readFile(path.join(r.outDir, f), 'utf8');
    for (const { spec } of findImports(src)) {
      assert.ok(spec.startsWith('./') || spec.startsWith('../'), `${f}: non-relative import ${spec}`);
      const target = path.resolve(path.dirname(path.join(r.outDir, f)), spec);
      assert.ok(target.startsWith(r.outDir + path.sep), `${f} escapes dist via ${spec}`);
      assert.ok((await stat(target)).isFile(), `${f}: ${spec} missing`);
      assert.ok(r.files.includes(path.relative(r.outDir, target).split(path.sep).join('/')));
    }
    assert.doesNotMatch(src, /packages\//);
  }
  for (const p of ['crypto-core', 'recovery', 'passkey-unlock', 'sync-client', 'receipts']) assert.ok(r.files.includes(`vendor/${p}/src/index.js`), p);
});

test('build: html is same-origin, placeholder-free, still strict CSP; sw not importing anything', async () => {
  const r = await fresh();
  const html = await readFile(path.join(r.outDir, 'index.html'), 'utf8');
  assert.ok(!html.includes('__WORKER_ORIGIN__'));
  assert.match(html, /connect-src 'self'; /);
  assert.match(html, /content="self"/);
  assert.match(html, /rel="manifest"/);
  assert.doesNotMatch(html, /unsafe-inline|<script(?![^>]*\bsrc=)/);
  const sw = await readFile(path.join(r.outDir, 'sw.js'), 'utf8');
  assert.doesNotMatch(sw, /^\s*(import|export)\b/m);
  new vm.Script(sw); // parses as a classic script
});

test('build: manifest fields valid and icons exist', async () => {
  const r = await fresh();
  const m = JSON.parse(await readFile(path.join(r.outDir, 'manifest.webmanifest'), 'utf8'));
  assert.equal(m.name, 'Aegistor'); assert.equal(m.display, 'standalone');
  assert.match(m.theme_color, /^#[0-9a-f]{6}$/i); assert.match(m.background_color, /^#[0-9a-f]{6}$/i);
  assert.equal(m.start_url, '/'); assert.equal(m.scope, '/');
  assert.ok(m.icons.some((i) => i.purpose === 'maskable'));
  assert.ok(m.icons.some((i) => i.sizes === '192x192') && m.icons.some((i) => i.sizes === '512x512'));
  for (const i of m.icons) assert.ok(r.files.includes('icons/' + path.basename(i.src)), i.src);
});

test('png generator: valid signature, dimensions, deterministic', () => {
  const p = makePng(64);
  assert.deepEqual([...p.subarray(0, 8)], [137, 80, 78, 71, 13, 10, 26, 10]);
  assert.equal(p.readUInt32BE(16), 64); assert.equal(p.readUInt32BE(20), 64);
  assert.deepEqual(p, makePng(64));
});

test('hash: stable for same input; changes when a file changes, is added, or renamed', async () => {
  const a = await fresh(), b = await fresh();
  assert.equal(a.hash, b.hash);
  const base = new Map([['a.js', 'x'], ['b.js', 'y']]);
  const h = hashFiles(base);
  assert.equal(hashFiles(new Map(base)), h);
  assert.notEqual(hashFiles(new Map([['a.js', 'x'], ['b.js', 'z']])), h);
  assert.notEqual(hashFiles(new Map([...base, ['c.js', '']])), h);
  assert.notEqual(hashFiles(new Map([['a.js', 'x'], ['c.js', 'y']])), h);
  assert.match(a.cacheName, /^aegistor-static-[0-9a-f]{16}$/);
});

test('precache list excludes sw.js and /v1, includes shell', async () => {
  const r = await fresh();
  assert.ok(r.precache.includes('/') && r.precache.includes('/index.html') && r.precache.includes('/src/main.js'));
  assert.ok(!r.precache.includes('/sw.js') && !r.precache.some((u) => u.startsWith('/v1')));
});

test('findImports: a quoted word "from" in a string list is not an import', () => {
  const src = "const K = ['categories', 'from', 'to'];\nimport { a } from './a.js';\nexport * from \"./b.js\";\nconst m = await import('./c.js');";
  assert.deepEqual(findImports(src).map((i) => i.spec), ['./a.js', './b.js', './c.js']);
});

test('build: the agent link CSP entry is absent by default and added only with loopbackLink', async () => {
  const off = await readFile(path.join((await fresh()).outDir, 'index.html'), 'utf8');
  assert.doesNotMatch(off, /127\.0\.0\.1|__LINK_SRC__/);
  const d = await mkdtemp(path.join(tmpdir(), 'aeg-dist-')); dirs.push(d);
  const on = await readFile(path.join((await build({ outDir: d, loopbackLink: true })).outDir, 'index.html'), 'utf8');
  assert.match(on, /connect-src 'self' ws:\/\/127\.0\.0\.1:\*; /);
  assert.ok(!on.includes('__LINK_SRC__'));
});

test('build: only the browser half of bridge-link is bundled (no Node proxy code in dist)', async () => {
  const r = await fresh();
  assert.ok(r.files.includes('vendor/bridge-link/src/tab.js'));
  assert.ok(!r.files.some((f) => /bridge-link\/src\/(ws|proxy|cli)\.js$/.test(f)));
  for (const f of r.files.filter((x) => x.endsWith('.js') && x !== 'sw.js')) {
    assert.doesNotMatch(await readFile(path.join(r.outDir, f), 'utf8'), /from ['"]node:/, f);
  }
});
