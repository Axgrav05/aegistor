import { test } from 'node:test';
import assert from 'node:assert/strict';
import { main, HELP, parseArgs, createRedactor, buildWranglerToml, buildCommands, NAME_RE } from '../src/install.js';
import { D1_SCHEMA } from '../../worker/src/d1-adapter.js';
import { verifyToken } from '../../worker/src/auth.js';
import { createHandler } from '../../worker/src/index.js';
import { createMemoryStorage } from '../../worker/src/storage.js';

const UUID = '11111111-2222-4333-8444-555555555555';
const ROOT = '/repo';

function harness({ answers = [], confirms = [], existing = [], fail = {}, nodeVersion = 'v22.14.0', whoami = 'You are logged in with an OAuth Token', deployOut = 'Deployed at https://myvault.acme.workers.dev', d1Out = `database_id = "${UUID}"`, fetchMode = null } = {}) {
  const h = { calls: [], files: new Map(), removed: [], out: [], err: [], secretOut: [], existing: new Set(existing) };
  let seed = 0;
  const qa = [...answers]; const qc = [...confirms];
  const deps = {
    async run(cmd, args, o = {}) {
      h.calls.push({ cmd, args: [...args], cwd: o.cwd, input: o.input });
      const key = [cmd, ...args].join(' ');
      for (const [pat, res] of Object.entries(fail)) if (key.includes(pat)) return typeof res === 'function' ? res() : res;
      if (key === 'npx wrangler --version') return { code: 0, stdout: '3.99.0\n', stderr: '' };
      if (key === 'npx wrangler whoami') return { code: 0, stdout: whoami, stderr: '' };
      if (key === 'npm run build') { h.existing.add(`${ROOT}/apps/web/dist`); return { code: 0, stdout: 'built', stderr: '' }; }
      if (key.includes('d1 create')) return { code: 0, stdout: d1Out, stderr: '' };
      if (key.includes('deploy')) return { code: 0, stdout: deployOut, stderr: '' };
      return { code: 0, stdout: '', stderr: '' };
    },
    fs: {
      async exists(p) { return h.existing.has(p) || h.files.has(p); },
      async writeFile(p, c) { h.files.set(p, c); },
      async rm(p) { h.removed.push(p); h.files.delete(p); },
    },
    prompt: { async ask() { return qa.shift() ?? ''; }, async confirm() { return qc.length ? qc.shift() : true; } },
    now: () => 1_800_000_000_000,
    random: (n) => Uint8Array.from({ length: n }, () => (seed++ * 37 + 11) & 255),
    out: (s) => h.out.push(s), err: (s) => h.err.push(s), secretOut: (s) => h.secretOut.push(s),
    nodeVersion, paths: { root: ROOT },
  };
  // Fake network: the REAL worker handler over in-memory storage, with the secret the installer set (no real Cloudflare).
  const storage = createMemoryStorage();
  const handle = createHandler({ storage: () => storage, now: () => 1_800_000_000_000 });
  h.fetches = [];
  h.fetchMode = fetchMode;
  deps.sleep = async () => {};
  deps.fetch = async (url, init) => {
    h.fetches.push({ url, init });
    if (typeof h.fetchMode === 'function') { const r = h.fetchMode(h.fetches.length); if (r) return r; }
    const sec = h.calls.find((c) => c.args.includes('secret'));
    const u = new URL(url);
    return handle(new Request(url, init), { TOKEN_SECRETS: sec.input }, null, u);
  };
  h.storage = storage;
  h.deps = deps;
  h.go = (argv) => main(argv, deps);
  h.logs = () => [...h.out, ...h.err].join('\n');
  return h;
}
const secretCall = (h) => h.calls.find((c) => c.args.includes('secret'));
const extractSecret = (h) => Object.values(JSON.parse(secretCall(h).input))[0];

test('parseArgs: defaults, flags, equals form, errors', () => {
  assert.deepEqual(parseArgs([]), { run: false, yes: false, name: undefined, databaseId: undefined, help: false, printToken: false });
  assert.equal(parseArgs(['--print-token']).printToken, true);
  assert.equal(parseArgs(['--run', '--yes', '--name=ab']).name, 'ab');
  assert.equal(parseArgs(['--name', 'my-vault']).name, 'my-vault');
  assert.throws(() => parseArgs(['--bogus']), /unknown/);
  assert.throws(() => parseArgs(['--name']), /needs a value/);
  assert.throws(() => parseArgs(['--name', 'Bad_Name']), /invalid --name/);
  assert.throws(() => parseArgs(['--run', '--dry-run']), /mutually/);
  assert.throws(() => parseArgs(['--database-id', 'nope']), /UUID/);
});

test('NAME_RE accepts/rejects', () => {
  for (const ok of ['a', 'aegistor', 'my-vault-2']) assert.ok(NAME_RE.test(ok));
  for (const bad of ['', '-a', 'a-', 'A', 'a_b', 'a.b', 'x'.repeat(64)]) assert.ok(!NAME_RE.test(bad), bad);
});

test('redactor replaces all occurrences and ignores short strings', () => {
  const r = createRedactor(); r.add('supersecretvalue'); r.add('x');
  assert.equal(r.redact('a supersecretvalue b supersecretvalue x'), 'a [REDACTED] b [REDACTED] x');
});

test('default is dry run: prints plan, runs nothing, writes nothing', async () => {
  const h = harness();
  assert.equal(await h.go(['--name', 'myvault']), 0);
  assert.equal(h.calls.length, 0);
  assert.equal(h.files.size, 0);
  assert.match(h.logs(), /DRY RUN/);
  assert.match(h.logs(), /npx wrangler d1 create myvault-db/);
  assert.match(h.logs(), /stranded/);
});

test('dry run works without a name and with --database-id', async () => {
  const h = harness();
  assert.equal(await h.go(['--database-id', UUID]), 0);
  assert.match(h.logs(), /<your-worker-name>/);
  assert.match(h.logs(), /Reuse D1/);
  assert.doesNotMatch(h.logs(), /d1 create/);
});

test('help and bad args', async () => {
  const h = harness();
  assert.equal(await h.go(['--help']), 0);
  assert.match(h.out.join('\n'), /Usage/);
  const h2 = harness();
  assert.equal(await h2.go(['--wat']), 2);
});

test('--run --yes without --name is refused before any command', async () => {
  const h = harness();
  assert.equal(await h.go(['--run', '--yes']), 2);
  assert.equal(h.calls.length, 0);
});

test('happy path: order of commands and cwd', async () => {
  const h = harness();
  assert.equal(await h.go(['--run', '--yes', '--name', 'myvault']), 0);
  const seq = h.calls.map((c) => [c.cmd, ...c.args].join(' ').replace(/--command .*$/, '--command SQL'));
  assert.deepEqual(seq, [
    'npx wrangler --version', 'npx wrangler whoami', 'npm run build',
    'npx wrangler d1 create myvault-db',
    'npx wrangler d1 execute myvault-db --remote --command SQL',
    'npx wrangler secret put TOKEN_SECRETS', 'npx wrangler deploy',
  ]);
  assert.equal(h.calls[2].cwd, `${ROOT}/apps/web`);
  assert.equal(h.calls[6].cwd, `${ROOT}/apps/worker`);
});

test('schema is passed via --command as one line, no temp file', async () => {
  const h = harness();
  await h.go(['--run', '--yes', '--name', 'myvault']);
  const exec = h.calls.find((c) => c.args.includes('execute'));
  assert.ok(!exec.args.includes('--file'));
  assert.equal(exec.args.at(-2), '--command');
  const sql = exec.args.at(-1);
  assert.ok(!/[\n\r]/.test(sql));
  assert.equal(sql, D1_SCHEMA.replace(/\s+/g, ' ').trim());
  assert.match(sql, /CREATE TABLE IF NOT EXISTS kv/);
  assert.match(sql, /CREATE TABLE IF NOT EXISTS replay/);
  assert.match(sql, /CREATE INDEX/);
  assert.match(sql, /;/);
  assert.equal(h.files.has(exec.args.at(-1)), false);
});

test('dry run prints a truncated SQL summary, not the whole schema', async () => {
  const h = harness();
  await h.go([]);
  assert.match(h.logs(), /--command "CREATE TABLE/);
  assert.match(h.logs(), /chars of SQL/);
  assert.ok(!h.logs().includes(D1_SCHEMA.replace(/\s+/g, ' ').trim()));
});

test('wrangler.toml content: bindings, assets, id, no secrets', async () => {
  const h = harness();
  await h.go(['--run', '--yes', '--name', 'myvault']);
  const toml = h.files.get(`${ROOT}/apps/worker/wrangler.toml`);
  assert.match(toml, /name = "myvault"/);
  assert.match(toml, /binding = "AEGISTOR_D1"/);
  assert.match(toml, new RegExp(`database_id = "${UUID}"`));
  assert.match(toml, /directory = "..\/web\/dist"/);
  assert.match(toml, /binding = "ASSETS"/);
  assert.doesNotMatch(toml, new RegExp(extractSecret(h)));
  assert.equal(toml, buildWranglerToml({ name: 'myvault', dbName: 'myvault-db', dbId: UUID }));
});

test('secret goes on stdin only, never argv; 32 random bytes base64url', async () => {
  const h = harness();
  await h.go(['--run', '--yes', '--name', 'myvault']);
  const secret = extractSecret(h);
  assert.match(secret, /^[A-Za-z0-9_-]{43}$/);
  for (const c of h.calls) assert.ok(![c.cmd, ...c.args].some((a) => a.includes(secret)), 'secret in argv');
  assert.ok(secretCall(h).input.includes(secret));
});

test('no secret or token appears in any log line; token printed exactly once via secretOut', async () => {
  const h = harness();
  await h.go(['--run', '--yes', '--name', 'myvault', '--print-token']);
  const secret = extractSecret(h);
  assert.equal(h.secretOut.length, 1);
  const token = h.secretOut[0];
  assert.match(token, /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/);
  const logs = h.logs();
  assert.ok(!logs.includes(secret));
  assert.ok(!logs.includes(token));
  assert.ok(![...h.files.values()].some((c) => c.includes(secret) || c.includes(token)), 'secret on disk');
  for (const c of h.calls) assert.ok(!JSON.stringify(c.args).includes(token));
  assert.match(logs, /NOT stored/);
  assert.match(logs, /CANNOT be recovered/);
  assert.match(logs, /rotate/);
});

test('minted token verifies with the real worker verifyToken (role user, admin, kid k1)', async () => {
  const h = harness();
  await h.go(['--run', '--yes', '--name', 'myvault', '--print-token']);
  const secret = extractSecret(h);
  const token = h.secretOut[0];
  const env = { TOKEN_SECRETS: secretCall(h).input };
  const req = new Request('https://x/v1/state', { headers: { authorization: `Bearer ${token}` } });
  const p = await verifyToken(req, env, { storage: { get: async () => null }, now: () => 1_800_000_000_000 + 60_000 });
  assert.deepEqual(p && { scope: p.scope, role: p.role }, { scope: 'admin', role: 'user' });
  assert.ok(secret.length >= 32);
});

test('a secret leaked by wrangler output is redacted in logs', async () => {
  const h = harness();
  const orig = h.deps.run;
  h.deps.run = async (cmd, args, o) => {
    const r = await orig(cmd, args, o);
    if (args.includes('deploy')) { const s = extractSecret(h); return { ...r, stdout: `${r.stdout}\nleak ${s}` }; }
    return r;
  };
  h.deps.run = h.deps.run.bind(null);
  await main(['--run', '--yes', '--name', 'myvault'], h.deps);
  assert.ok(!h.logs().includes(extractSecret(h)));
});

test('prints URL and next steps', async () => {
  const h = harness();
  await h.go(['--run', '--yes', '--name', 'myvault']);
  assert.match(h.logs(), /https:\/\/myvault\.acme\.workers\.dev/);
  assert.match(h.logs(), /RECOVERY KEY/);
  assert.match(h.logs(), /onboarding/);
});

test('missing URL in deploy output is reported honestly (--print-token still works; default cannot make a link)', async () => {
  const h = harness({ deployOut: 'ok' });
  assert.equal(await h.go(['--run', '--yes', '--name', 'myvault', '--print-token']), 0);
  assert.match(h.logs(), /did not print a workers\.dev URL/);
  assert.equal(h.fetches.length, 0);
  const h2 = harness({ deployOut: 'ok' });
  assert.equal(await h2.go(['--run', '--yes', '--name', 'myvault']), 1);
  assert.match(h2.err.join('\n'), /step 8\/9/);
  assert.match(h2.err.join('\n'), /--print-token/);
  assert.equal(h2.secretOut.length, 0);
  assert.match(h2.err.join('\n'), /was deployed/);
});

const LINK_RE = /^https:\/\/myvault\.acme\.workers\.dev\/#pair=([A-Za-z0-9_-]{43})$/;

test('default: prints ONE pairing link (not a raw token) and the code redeems against the real worker', async () => {
  const h = harness();
  assert.equal(await h.go(['--run', '--yes', '--name', 'myvault']), 0);
  assert.equal(h.secretOut.length, 2, 'link then admin token');
  const link = h.secretOut[0];
  const adminTok = h.secretOut[1];
  const m = LINK_RE.exec(link);
  assert.ok(m, link);
  assert.ok(new URL(link).hash.startsWith('#pair='));
  assert.equal(new URL(link).search, '');
  // one create call, short-lived admin bearer, rw scope, 60 min
  assert.equal(h.fetches.length, 1);
  const f = h.fetches[0];
  assert.equal(f.url, 'https://myvault.acme.workers.dev/v1/pair');
  assert.equal(f.init.method, 'POST');
  assert.deepEqual(JSON.parse(f.init.body), { scope: 'rw', ttlSeconds: 3600 });
  const boot = /^Bearer (.+)$/.exec(f.init.headers.authorization)[1];
  const claims = JSON.parse(Buffer.from(boot.split('.')[0], 'base64url').toString());
  assert.equal(claims.scope, 'admin');
  assert.equal(claims.exp - 1_800_000_000, 300);
  // server stored only the hash
  const keys = (await h.storage.list('pair/')).map((k) => k.key);
  assert.equal(keys.length, 1);
  assert.ok(!keys[0].includes(m[1]));
  // redeeming the printed code yields a rw user token, exactly once
  const handle = createHandler({ storage: () => h.storage, now: () => 1_800_000_000_000 });
  const env = { TOKEN_SECRETS: secretCall(h).input };
  const post = () => handle(new Request('https://myvault.acme.workers.dev/v1/pair/redeem', { method: 'POST', body: JSON.stringify({ code: m[1] }) }), env);
  const r = await post();
  assert.equal(r.status, 200);
  const t = await r.json();
  assert.equal(t.scope, 'rw');
  assert.equal((await post()).status, 401);
  // output: explains, never repeats link/code/boot token, mentions no key material
  const logs = h.logs();
  assert.match(logs, /PAIRING LINK/);
  assert.match(logs, /60 minutes/);
  assert.match(logs, /works ONCE/);
  assert.match(logs, /NO encryption keys/);
  assert.match(logs, /re-run this installer/);
  assert.doesNotMatch(logs, /FIRST DEVICE TOKEN/);
  // second secretOut: a separate admin token, 23 h, verifies against the real verifier, clearly labelled, never repeated
  assert.match(adminTok, /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/);
  assert.notEqual(adminTok, boot);
  const ac = JSON.parse(Buffer.from(adminTok.split('.')[0], 'base64url').toString());
  assert.deepEqual([ac.scope, ac.role, ac.kid, ac.exp - 1_800_000_000], ['admin', 'user', 'k1', 23 * 3600]);
  const p = await verifyToken(new Request('https://x/v1/devices', { headers: { authorization: `Bearer ${adminTok}` } }), env, { storage: h.storage, now: () => 1_800_000_000_000 + 60_000 });
  assert.equal(p.scope, 'admin');
  assert.match(logs, /ADMIN TOKEN/);
  assert.match(logs, /Add a device/);
  assert.match(logs, /password manager/);
  assert.match(logs, /23 hours/);
  assert.ok(logs.indexOf('PAIRING LINK') < logs.indexOf('ADMIN TOKEN'));
  assert.ok(!logs.includes(adminTok));
  for (const secretValue of [link, m[1], boot, adminTok, extractSecret(h)]) assert.ok(!logs.includes(secretValue));
  assert.ok(![...h.files.values()].some((c) => c.includes(m[1]) || c.includes(boot)));
  for (const c of h.calls) assert.ok(!JSON.stringify(c.args).includes(m[1]));
});

test('--print-token keeps the old behaviour: raw admin token, no network call, no link', async () => {
  const h = harness();
  assert.equal(await h.go(['--run', '--yes', '--name', 'myvault', '--print-token']), 0);
  assert.equal(h.fetches.length, 0);
  assert.equal(h.secretOut.length, 1);
  assert.match(h.secretOut[0], /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/);
  assert.doesNotMatch(h.logs(), /PAIRING LINK/);
  assert.doesNotMatch(h.logs(), /ADMIN TOKEN \(shown ONCE, separate/);
  assert.match(h.logs(), /FIRST DEVICE TOKEN/);
});

test('dry run describes the pairing link, and --print-token variant', async () => {
  const h = harness();
  await h.go(['--name', 'myvault']);
  assert.match(h.logs(), /POST <your-url>\/v1\/pair/);
  assert.match(h.logs(), /#pair=<one-time code>/);
  assert.match(h.logs(), /valid 60 min, works once/);
  assert.doesNotMatch(h.logs(), /Mint ONE first device token/);
  const h2 = harness();
  await h2.go(['--name', 'myvault', '--print-token']);
  assert.match(h2.logs(), /\(--print-token\) Mint ONE first device token/);
  assert.match(h.logs(), /ONE separate admin token \(23 h; needed for "Add a device"/);
  assert.doesNotMatch(h2.logs(), /v1\/pair/);
  assert.equal(h.fetches.length + h2.fetches.length, 0);
  assert.match(HELP, /--print-token/);
  assert.match(HELP, /BOTH are printed/);
  assert.match(HELP, /Add a device/);
});

test('pairing: retries while the new deployment is not live yet, then succeeds', async () => {
  const h = harness({ fetchMode: (n) => (n < 3 ? (n === 1 ? new Response('x', { status: 503 }) : Promise.reject(new TypeError('fetch failed'))) : null) });
  assert.equal(await h.go(['--run', '--yes', '--name', 'myvault']), 0);
  assert.equal(h.fetches.length, 3);
  assert.match(h.secretOut[0], LINK_RE);
});

test('pairing: persistent failure exits 1, prints no link, says deployed and how to get a token', async () => {
  const h = harness({ fetchMode: () => new Response('x', { status: 503 }) });
  assert.equal(await h.go(['--run', '--yes', '--name', 'myvault']), 1);
  assert.equal(h.fetches.length, 5);
  assert.equal(h.secretOut.length, 0);
  assert.match(h.err.join('\n'), /step 8\/9/);
  assert.match(h.err.join('\n'), /HTTP 503/);
  assert.match(h.err.join('\n'), /--print-token/);
  assert.match(h.err.join('\n'), /was deployed/);
  assert.ok(!h.secretOut.some((x) => /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(x)), 'no admin token printed when the link failed');
});

test('pairing: auth rejection is not retried; bad bodies are refused; missing fetch is refused', async () => {
  const h = harness({ fetchMode: () => new Response('{}', { status: 403 }) });
  assert.equal(await h.go(['--run', '--yes', '--name', 'myvault']), 1);
  assert.equal(h.fetches.length, 1);
  assert.match(h.err.join('\n'), /rejected the pairing request \(HTTP 403\)/);
  const h2 = harness({ fetchMode: () => new Response(JSON.stringify({ code: 'short' }), { status: 201 }) });
  assert.equal(await h2.go(['--run', '--yes', '--name', 'myvault']), 1);
  assert.match(h2.err.join('\n'), /no valid code/);
  assert.equal(h2.secretOut.length, 0);
  const h3 = harness();
  delete h3.deps.fetch;
  assert.equal(await h3.go(['--run', '--yes', '--name', 'myvault']), 1);
  assert.match(h3.err.join('\n'), /no network client/);
});

test('preflight: old Node stops before any command', async () => {
  const h = harness({ nodeVersion: 'v20.11.0' });
  assert.equal(await h.go(['--run', '--yes', '--name', 'a']), 1);
  assert.equal(h.calls.length, 0);
  assert.match(h.logs(), /Node >= 22/);
});

test('preflight: wrangler unreachable stops', async () => {
  const h = harness({ fail: { '--version': { code: 1, stdout: '', stderr: 'npm ERR' } } });
  assert.equal(await h.go(['--run', '--yes', '--name', 'a']), 1);
  assert.equal(h.calls.length, 1);
  assert.match(h.logs(), /wrangler is not reachable/);
  assert.match(h.logs(), /step 1\/9/);
});

test('preflight: not logged in prints instructions and stops', async () => {
  const h = harness({ whoami: 'You are not authenticated. Please run `wrangler login`.' });
  assert.equal(await h.go(['--run', '--yes', '--name', 'a']), 1);
  assert.match(h.logs(), /npx wrangler login/);
  assert.equal(h.calls.length, 2);
  assert.match(h.logs(), /nothing was created/);
});

test('preflight: whoami non-zero exit also counts as not logged in', async () => {
  const h = harness({ fail: { whoami: { code: 1, stdout: '', stderr: 'x' } } });
  assert.equal(await h.go(['--run', '--yes', '--name', 'a']), 1);
  assert.match(h.logs(), /not logged in/i);
});

test('interactive: prompts for name, default applies, decline cancels with no commands after preflight', async () => {
  const h = harness({ answers: [''], confirms: [true] });
  assert.equal(await h.go(['--run']), 0);
  assert.ok(h.calls.some((c) => c.args.includes('aegistor-db')));
  const h2 = harness({ answers: ['myvault'], confirms: [false] });
  assert.equal(await h2.go(['--run']), 1);
  assert.equal(h2.calls.length, 2); // only preflight
  assert.match(h2.logs(), /cancelled/);
});

test('interactive: invalid name rejected', async () => {
  const h = harness({ answers: ['Bad Name'] });
  assert.equal(await h.go(['--run']), 1);
  assert.match(h.logs(), /invalid worker name/);
});

test('hostname/passkey warning is shown in run mode', async () => {
  const h = harness();
  await h.go(['--run', '--yes', '--name', 'myvault']);
  assert.match(h.logs(), /recovery key still unlocks/i);
});

test('existing wrangler.toml: --yes refuses, nothing created', async () => {
  const h = harness({ existing: [`${ROOT}/apps/worker/wrangler.toml`] });
  assert.equal(await h.go(['--run', '--yes', '--name', 'myvault']), 1);
  assert.ok(!h.calls.some((c) => c.args.includes('d1')));
  assert.match(h.logs(), /already exists/);
  assert.equal(h.files.size, 0);
});

test('existing wrangler.toml: interactive decline keeps file; accept overwrites', async () => {
  const p = `${ROOT}/apps/worker/wrangler.toml`;
  const h = harness({ existing: [p], confirms: [true, false] });
  assert.equal(await h.go(['--run', '--name', 'myvault']), 1);
  assert.equal(h.files.has(p), false);
  const h2 = harness({ existing: [p], confirms: [true, true] });
  assert.equal(await h2.go(['--run', '--name', 'myvault']), 0);
  assert.ok(h2.files.get(p).includes('myvault'));
});

test('build failure: reports step 3, nothing created, no d1 call', async () => {
  const h = harness({ fail: { 'npm run build': { code: 1, stdout: '', stderr: 'boom' } } });
  assert.equal(await h.go(['--run', '--yes', '--name', 'a']), 1);
  assert.match(h.logs(), /step 3\/9/);
  assert.match(h.logs(), /nothing was created/);
  assert.ok(!h.calls.some((c) => c.args.includes('d1')));
});

test('d1 create without parsable id: reports DB exists, gives resume hint', async () => {
  const h = harness({ d1Out: 'created but no id' });
  assert.equal(await h.go(['--run', '--yes', '--name', 'a']), 1);
  assert.match(h.logs(), /step 4\/9/);
  assert.match(h.logs(), /D1 database "a-db" was created/);
  assert.match(h.logs(), /d1 list/);
  assert.match(h.logs(), /d1 delete a-db/);
});

test('schema failure after create: lists created DB, resume with --database-id', async () => {
  const h = harness({ fail: { 'd1 execute': { code: 1, stdout: '', stderr: 'sql error' } } });
  assert.equal(await h.go(['--run', '--yes', '--name', 'a']), 1);
  assert.match(h.logs(), new RegExp(`--database-id ${UUID}`));
  assert.equal(h.files.size, 0);
});

test('--database-id skips d1 create but applies schema', async () => {
  const h = harness();
  assert.equal(await h.go(['--run', '--yes', '--name', 'a', '--database-id', UUID]), 0);
  assert.ok(!h.calls.some((c) => c.args.includes('create')));
  const ex = h.calls.find((c) => c.args.includes('execute'));
  assert.match(ex.args.at(-1), /CREATE TABLE IF NOT EXISTS kv/);
  assert.ok(h.files.get(`${ROOT}/apps/worker/wrangler.toml`).includes(UUID));
});

test('secret put failure: no token printed, no false claim that secret was set', async () => {
  const h = harness({ fail: { 'secret put': { code: 1, stdout: '', stderr: 'denied' } } });
  assert.equal(await h.go(['--run', '--yes', '--name', 'a']), 1);
  assert.equal(h.secretOut.length, 0);
  assert.match(h.logs(), /step 6\/9/);
  assert.doesNotMatch(h.logs(), /secret TOKEN_SECRETS was set/);
  assert.match(h.logs(), /wrangler\.toml was written/);
});

test('deploy failure: no token, no URL, secret reported as set, cleanup listed', async () => {
  const h = harness({ fail: { deploy: { code: 1, stdout: '', stderr: 'quota' } } });
  assert.equal(await h.go(['--run', '--yes', '--name', 'a']), 1);
  assert.equal(h.secretOut.length, 0);
  assert.match(h.logs(), /step 7\/9/);
  assert.match(h.logs(), /secret TOKEN_SECRETS was set/);
  assert.doesNotMatch(h.logs(), /was deployed/);
  assert.match(h.logs(), /rm \/repo\/apps\/worker\/wrangler\.toml/);
  assert.ok(!h.logs().includes(extractSecret(h)));
});

test('runner throwing (ENOENT) is a clear failure', async () => {
  const h = harness();
  h.deps.run = async () => { throw new Error('spawn npx ENOENT'); };
  assert.equal(await h.go(['--run', '--yes', '--name', 'a']), 1);
  assert.match(h.logs(), /ENOENT/);
});

test('buildCommands: no stdin value in argv, secret step documents stdin', () => {
  const c = buildCommands({ worker: '/w', web: '/web', name: 'n', dbName: 'n-db' });
  assert.deepEqual(c.secret.args, ['wrangler', 'secret', 'put', 'TOKEN_SECRETS']);
  assert.ok(c.secret.stdinNote);
});

const failBuild = (stdout, stderr = '') => harness({ fail: { 'npm run build': { code: 1, stdout, stderr } } });

test('failure shows the LAST 25 lines of stdout+stderr (tail truncation, stderr kept)', async () => {
  const stdout = Array.from({ length: 40 }, (_, i) => `out-${i}`).join('\n');
  const h = failBuild(stdout, 'the real stderr error');
  await h.go(['--run', '--yes', '--name', 'a']);
  const log = h.err.join('\n');
  assert.match(log, /the real stderr error/);
  assert.match(log, /out-39/);
  assert.match(log, /out-16/);
  assert.ok(!/out-15\b/.test(log));
  assert.ok(!/out-0\b/.test(log));
});

test('failure output strips ANSI color codes', async () => {
  const h = failBuild('\x1b[31mX [ERROR]\x1b[0m bad thing \x1b[1;33mwarn\x1b[39m');
  await h.go(['--run', '--yes', '--name', 'a']);
  const log = h.err.join('\n');
  assert.match(log, /X \[ERROR\] bad thing warn/);
  assert.ok(!log.includes('\x1b'));
});

test('a secret in failing command output is redacted', async () => {
  const h = harness();
  const orig = h.deps.run;
  h.deps.run = async (cmd, args, o) => {
    if (args.includes('deploy')) return { code: 1, stdout: '', stderr: `boom ${extractSecret(h)} and ${JSON.parse(secretCall(h).input).k1}` };
    return orig(cmd, args, o);
  };
  assert.equal(await h.go(['--run', '--yes', '--name', 'a']), 1);
  const s = extractSecret(h);
  assert.ok(!h.logs().includes(s));
  assert.match(h.err.join('\n'), /boom \[REDACTED\]/);
});

test('hint: fetch failed -> network/VPN/proxy', async () => {
  const h = failBuild('', 'TypeError: fetch failed');
  await h.go(['--run', '--yes', '--name', 'a']);
  assert.match(h.err.join('\n'), /Hint: .*VPN or proxy/);
});

test('hint: No such module "node:" -> nodejs_compat', async () => {
  const h = failBuild('', 'No such module "node:crypto".');
  await h.go(['--run', '--yes', '--name', 'a']);
  assert.match(h.err.join('\n'), /Hint: .*nodejs_compat/);
});

test('hint: Authentication error -> npx wrangler login', async () => {
  const h = failBuild('A request to the Cloudflare API failed. Authentication error [code: 10000]');
  await h.go(['--run', '--yes', '--name', 'a']);
  assert.match(h.err.join('\n'), /Hint: .*npx wrangler login/);
});

test('no hint when output matches nothing; no duplicate login hint in preflight', async () => {
  const h = failBuild('', 'boom');
  await h.go(['--run', '--yes', '--name', 'a']);
  assert.ok(!h.err.join('\n').includes('Hint:'));
  const h2 = harness({ whoami: 'You are not logged in' });
  await h2.go(['--run', '--yes', '--name', 'a']);
  assert.ok(!h2.err.join('\n').includes('Hint:'));
});

// Both printed admin-token paths work end to end against the REAL worker handler: scope admin, role user, 23 h, and they can
// enroll a step-up credential (synthetic authenticator; no real WebAuthn device involved).
import { createAuthenticator } from '../../worker/test/webauthn-fixture.js';
for (const [label, args, pick] of [
  ['--print-token', ['--run', '--yes', '--name', 'myvault', '--print-token'], (h) => h.secretOut[0]],
  ['default (pairing link + admin token)', ['--run', '--yes', '--name', 'myvault'], (h) => h.secretOut[1]],
]) {
  test(`installer admin token (${label}) is a human device token that can enroll step-up against the real worker`, async () => {
    const h = harness({ fetchMode: label.startsWith('default') ? 'ok' : null });
    assert.equal(await h.go(args), 0);
    const token = pick(h);
    const env = { TOKEN_SECRETS: secretCall(h).input };
    const claims = JSON.parse(Buffer.from(token.split('.')[0], 'base64url').toString());
    assert.deepEqual([claims.scope, claims.role, claims.exp - 1_800_000_000], ['admin', 'user', 23 * 3600]);
    const p = await verifyToken(new Request('https://x/v1/devices', { headers: { authorization: `Bearer ${token}` } }), env, { storage: h.storage ?? createMemoryStorage(), now: () => 1_800_000_000_000 + 60_000 });
    assert.deepEqual(p && [p.scope, p.role], ['admin', 'user']);
    const handle = createHandler({ storage: () => createMemoryStorage(), now: () => 1_800_000_000_000 + 60_000 });
    const a = createAuthenticator({ origin: 'https://myvault.acme.workers.dev', rpId: 'myvault.acme.workers.dev' });
    const r = await handle(new Request('https://myvault.acme.workers.dev/v1/stepup/credential', {
      method: 'POST', headers: { authorization: `Bearer ${token}` }, body: JSON.stringify({ credentialId: a.credentialId, publicKey: a.publicKey }),
    }), env);
    assert.equal(r.status, 201);
  });
}
