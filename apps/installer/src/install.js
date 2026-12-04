// SPDX-License-Identifier: Apache-2.0
// Aegistor installer core. Every side effect (commands, files, prompts, clock, randomness, output)
// is injected through `deps`, so tests never touch Cloudflare, the network or the real disk.
import { signToken as defaultSignToken } from '../../worker/src/auth.js';
import { D1_SCHEMA } from '../../worker/src/d1-adapter.js';

export const COMPAT_DATE = '2025-01-01'; // same as wrangler.toml.example (a fixed, known-good date)
export const NAME_RE = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
const UUID_RE = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i;
const WORKERS_DEV_RE = /https:\/\/[a-z0-9][a-z0-9.-]*\.workers\.dev/i;
const TOTAL_STEPS = 9;
const TOKEN_LIFETIME_S = 23 * 3600; // verifier caps at 24 h; stay under it to tolerate clock skew
const PAIR_TTL_S = 60 * 60; // pairing link validity (worker max is 60 min)
const BOOTSTRAP_TOKEN_S = 5 * 60; // short-lived admin token used only to create the pairing link; never printed
const PAIR_ATTEMPTS = 5;
const PAIR_RETRY_MS = 3000;
const NPX = 'npx';

export class InstallError extends Error {}

export const HELP = `aegistor-install: deploy your own Aegistor instance to Cloudflare (via the wrangler CLI)

Usage: aegistor-install [--name <worker-name>] [--run] [--yes] [--database-id <id>] [--print-token]

  (default)          Dry run: print the plan and the exact commands. Runs nothing, writes nothing.
  --run              Actually execute the plan.
  --dry-run          Explicit dry run (the default).
  --yes              Non-interactive: accept confirmations. Requires --name with --run.
                     Never overwrites an existing apps/worker/wrangler.toml.
  --name <name>      Worker name (lowercase letters, digits, hyphens). It becomes part of your hostname.
  --database-id <id> Reuse an existing D1 database (skips creation; schema is idempotent).
  --print-token      Print ONLY a raw 23 h admin bearer token (the older behaviour): no pairing link, no network call.
                     By default BOTH are printed: a one-time pairing link (valid 60 min, works once, read/write API
                     access only) and a separate 23 h admin token, which is needed to use "Add a device" in the web app.
                     Neither carries any encryption key.
  --help             This text.
`;

export function parseArgs(argv) {
  const o = { run: false, yes: false, name: undefined, databaseId: undefined, help: false, printToken: false };
  let explicitDry = false;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const val = (flag) => {
      if (a.startsWith(`${flag}=`)) return a.slice(flag.length + 1);
      const v = argv[++i];
      if (v === undefined || v.startsWith('--')) throw new InstallError(`${flag} needs a value`);
      return v;
    };
    if (a === '--run') o.run = true;
    else if (a === '--dry-run') explicitDry = true;
    else if (a === '--yes' || a === '-y') o.yes = true;
    else if (a === '--print-token') o.printToken = true;
    else if (a === '--help' || a === '-h') o.help = true;
    else if (a === '--name' || a.startsWith('--name=')) o.name = val('--name');
    else if (a === '--database-id' || a.startsWith('--database-id=')) o.databaseId = val('--database-id');
    else throw new InstallError(`unknown argument: ${a}`);
  }
  if (o.run && explicitDry) throw new InstallError('--run and --dry-run are mutually exclusive');
  if (o.name !== undefined && !NAME_RE.test(o.name)) throw new InstallError('invalid --name: use lowercase letters, digits and hyphens (1-63 chars, no leading/trailing hyphen)');
  if (o.databaseId !== undefined && !UUID_RE.test(o.databaseId)) throw new InstallError('invalid --database-id (expected a UUID)');
  return o;
}

/** Replaces every registered secret value with a placeholder in any string passed through it. */
export function createRedactor() {
  const secrets = new Set();
  return {
    add(s) { if (typeof s === 'string' && s.length >= 8) secrets.add(s); },
    redact(text) {
      let t = String(text);
      for (const s of secrets) t = t.split(s).join('[REDACTED]');
      return t;
    },
  };
}

const ANSI_RE = /\x1b\[[0-9;?]*[ -\/]*[@-~]|\x1b\][^\x07]*(?:\x07|\x1b\\)/g;
export const TAIL_LINES = 25;

/** Strips ANSI escapes and keeps the last `n` non-empty-trimmed lines (the error is at the end, not the start). */
export function tailLines(text, n = TAIL_LINES) {
  const lines = String(text).replace(ANSI_RE, '').replace(/\r\n?/g, '\n').trim().split('\n');
  return lines.slice(-n).join('\n');
}

export const KNOWN_ISSUES = [
  { re: /fetch failed/i, hint: 'Network problem reaching Cloudflare. Check your internet connection, and turn off any VPN or proxy (or configure HTTPS_PROXY), then re-run.' },
  { re: /No such module "node:/i, hint: 'The Worker needs the Node.js compatibility flag. Make sure compatibility_flags = ["nodejs_compat"] is set in apps/worker/wrangler.toml (the installer writes it), then re-run.' },
  { re: /Authentication error|not logged in/i, hint: 'Cloudflare login missing or expired. Run: npx wrangler login, then re-run this installer.' },
];

/** Hints for a failure message; skips one that the message already spells out. */
export function hintsFor(message) {
  return KNOWN_ISSUES.filter((k) => k.re.test(message)).map((k) => k.hint).filter((h) => !message.includes(h.split(': ').pop().replace(/, then.*$/, '')));
}

export function buildWranglerToml({ name, dbName, dbId }) {
  return `# Generated by aegistor-install. Gitignored. Contains NO secrets (TOKEN_SECRETS is a Worker secret).
# Your passkeys are bound to the hostname this Worker is served from. Do not rename or move it.
name = "${name}"
main = "src/index.js"
compatibility_date = "${COMPAT_DATE}"
compatibility_flags = ["nodejs_compat"]

[[d1_databases]]
binding = "AEGISTOR_D1"
database_name = "${dbName}"
database_id = "${dbId}"

# Same-origin static web app. Built by the installer (apps/web: npm run build).
[assets]
directory = "../web/dist"
binding = "ASSETS"
run_worker_first = true

[vars]
# Same origin: no cross-origin browser clients are allowed.
ALLOWED_ORIGINS = ""
HISTORY_LIMIT = "50"
MAX_STATE_BYTES = "5242880"
MAX_FILE_BYTES = "10485760"
MAX_FILES = "10000"
MAX_TOTAL_FILE_BYTES = "1073741824"
TOKEN_AUD = "aegistor"
TOKEN_ISS = "aegistor"
`;
}

const b64url = (bytes) => Buffer.from(bytes).toString('base64url');

/** The exact commands, shared by the dry-run plan and the real run so they cannot diverge. */
// Passed via --command (not --file): wrangler's file-upload step failed with "fetch failed" on some networks.
export const SCHEMA_ONE_LINE = D1_SCHEMA.replace(/\s+/g, ' ').trim();

export function buildCommands({ worker, web, name, dbName }) {
  return {
    version: { cmd: NPX, args: ['wrangler', '--version'], cwd: worker },
    whoami: { cmd: NPX, args: ['wrangler', 'whoami'], cwd: worker },
    build: { cmd: 'npm', args: ['run', 'build'], cwd: web },
    d1Create: { cmd: NPX, args: ['wrangler', 'd1', 'create', dbName], cwd: worker },
    d1Schema: { cmd: NPX, args: ['wrangler', 'd1', 'execute', dbName, '--remote', '--command', SCHEMA_ONE_LINE], cwd: worker },
    secret: { cmd: NPX, args: ['wrangler', 'secret', 'put', 'TOKEN_SECRETS'], cwd: worker, stdinNote: '<TOKEN_SECRETS JSON, generated at run time, piped on stdin>' },
    deploy: { cmd: NPX, args: ['wrangler', 'deploy'], cwd: worker },
    cleanupD1: `${NPX} wrangler d1 delete ${dbName}`,
    cleanupWorker: `${NPX} wrangler delete --name ${name}`,
  };
}

const showSchema = (c) => `${[c.cmd, ...c.args.slice(0, -1)].join(' ')} "${SCHEMA_ONE_LINE.slice(0, 40)}... (${SCHEMA_ONE_LINE.length} chars of SQL)"`;
const show = (c) => `${[c.cmd, ...c.args].join(' ')}${c.stdinNote ? `   (stdin: ${c.stdinNote})` : ''}`;

export const HOSTNAME_WARNING = `IMPORTANT: choose a stable name.
Passkeys are bound to the hostname your instance is served from (<name>.<your-subdomain>.workers.dev, or a custom
domain). If you later change the Worker name, your workers.dev subdomain, or move to another domain, existing passkeys
STOP WORKING for that instance (they are stranded). Your recovery key still unlocks your data, and you can enrol new
passkeys afterwards, but pick a name you will keep.`;

/**
 * @param {string[]} argv
 * @param {object} deps {run, fs:{exists,writeFile,rm}, prompt:{ask,confirm}, now, random, out, err, secretOut,
 *   nodeVersion, signToken?, fetch?, sleep?, paths:{root}}
 * @returns {Promise<number>} exit code
 */
export async function main(argv, deps) {
  const redactor = createRedactor();
  const out = (s = '') => deps.out(redactor.redact(s));
  const err = (s = '') => deps.err(redactor.redact(s));
  let opts;
  try { opts = parseArgs(argv); } catch (e) { err(`error: ${e.message}`); err(HELP); return 2; }
  if (opts.help) { out(HELP); return 0; }

  const worker = `${deps.paths.root}/apps/worker`;
  const web = `${deps.paths.root}/apps/web`;
  const tomlPath = `${worker}/wrangler.toml`;
  const state = { name: opts.name, dbName: undefined, dbId: opts.databaseId, tomlWritten: false, secretSet: false, deployed: false, createdDb: false };
  let current = { n: 0, title: 'startup' };

  const exec = async (spec, { quiet = false, input } = {}) => {
    out(`$ ${show(spec)}`);
    let res;
    try { res = await deps.run(spec.cmd, spec.args, { cwd: spec.cwd, input }); } catch (e) {
      throw new InstallError(`could not run ${spec.cmd}: ${redactor.redact(e.message)}`);
    }
    if (res.code !== 0) {
      const tail = tailLines(redactor.redact(`${res.stdout || ''}\n${res.stderr || ''}`));
      throw new InstallError(`command failed (exit ${res.code}): ${show(spec)}${tail ? `\n${tail}` : ''}`);
    }
    if (!quiet && res.stdout) out(res.stdout.trim().split('\n').slice(-8).join('\n'));
    return res;
  };

  const step = async (n, title, fn) => {
    current = { n, title };
    out('');
    out(`[${n}/${TOTAL_STEPS}] ${title}`);
    return fn();
  };

  const fail = (e) => {
    err('');
    const msg = e instanceof InstallError ? e.message : redactor.redact(e && e.message ? e.message : String(e));
    err(`FAILED at step ${current.n}/${TOTAL_STEPS} (${current.title}): ${msg}`);
    for (const h of hintsFor(msg)) { err(''); err(`Hint: ${h}`); }
    err('');
    err('State of your account/disk right now (only what is listed was actually done):');
    const done = [];
    if (state.createdDb) done.push(`- D1 database "${state.dbName}" was created${state.dbId ? ` (id ${state.dbId})` : ' (id not captured; run: npx wrangler d1 list)'}`);
    else if (state.dbId) done.push(`- using existing D1 database id ${state.dbId}`);
    if (state.tomlWritten) done.push(`- ${tomlPath} was written`);
    if (state.secretSet) done.push('- Worker secret TOKEN_SECRETS was set (the value is not recorded anywhere)');
    if (state.deployed) done.push(`- Worker "${state.name}" was deployed`);
    if (!done.length) done.push('- nothing was created');
    for (const d of done) err(d);
    const c = buildCommands({ worker, web, name: state.name || '<name>', dbName: state.dbName || '<name>-db' });
    err('');
    err('To resume: fix the cause and re-run with the same --name' + (state.dbId ? ` and --database-id ${state.dbId}` : '') + '.');
    err('To clean up manually:');
    if (state.deployed) err(`  ${c.cleanupWorker}`);
    if (state.createdDb) err(`  ${c.cleanupD1}`);
    if (state.tomlWritten) err(`  rm ${tomlPath}`);
    if (!state.deployed && !state.createdDb && !state.tomlWritten) err('  (nothing to clean up)');
    err('Note: a freshly generated token secret is never reused; a re-run generates a new one.');
    return 1;
  };

  // ---------------------------------------------------------------- dry run
  if (!opts.run) {
    const name = opts.name || '<your-worker-name>';
    const dbName = `${name}-db`;
    const c = buildCommands({ worker, web, name, dbName });
    out('DRY RUN: nothing is executed or written. Re-run with --run to deploy.');
    out('');
    out(HOSTNAME_WARNING);
    out('');
    out('Plan:');
    out(`1. Preflight: Node >= 22, wrangler reachable, logged in\n     $ ${show(c.version)}\n     $ ${show(c.whoami)}`);
    out(`2. Choose the worker name (${opts.name ? `"${opts.name}"` : 'you will be asked'}) and confirm the hostname warning above`);
    out(`3. Build the web app\n     $ ${show(c.build)}  (in ${web})`);
    out(opts.databaseId
      ? `4. Reuse D1 database ${opts.databaseId}; apply the schema\n     $ ${showSchema(c.d1Schema)}`
      : `4. Create the D1 database and apply the schema\n     $ ${show(c.d1Create)}\n     $ ${showSchema(c.d1Schema)}`);
    out(`5. Write ${tomlPath} (gitignored; refuses to overwrite an existing file without confirmation)`);
    out(`6. Generate TOKEN_SECRETS (32 random bytes, base64url) and set it\n     $ ${show(c.secret)}`);
    out(`7. Deploy\n     $ ${show(c.deploy)}`);
    if (opts.printToken) {
      out('8. (--print-token) Mint ONE first device token (role "user", scope admin, 23 h) with the new secret. Printed once, never stored.');
    } else {
      out(`8. Mint a 5 min admin token with the new secret (never printed), use it to call POST <your-url>/v1/pair, and print ONE pairing link\n     <your-url>/#pair=<one-time code>  (valid 60 min, works once, read/write access only, carries no encryption keys). The code is never stored.\n   Then mint and print ONE separate admin token (23 h; needed for "Add a device"; store it in a password manager). Neither is stored.`);
    }
    out('9. Print the URL and next steps');
    return 0;
  }

  // ---------------------------------------------------------------- real run
  if (opts.yes && !opts.name) { err('error: --yes with --run requires --name (the hostname cannot be changed later without stranding passkeys)'); return 2; }
  const confirm = async (q) => (opts.yes ? true : deps.prompt.confirm(q));

  try {
    await step(1, 'Preflight', async () => {
      const major = Number(String(deps.nodeVersion).replace(/^v/, '').split('.')[0]);
      if (!(major >= 22)) throw new InstallError(`Node >= 22 is required (found ${deps.nodeVersion}). Install Node 22+ and retry.`);
      const c = buildCommands({ worker, web, name: 'x', dbName: 'x' });
      const v = await exec(c.version, { quiet: true }).catch((e) => {
        throw new InstallError(`wrangler is not reachable via npx.\n${e.message}\nInstall Node/npm with network access, then check: npx wrangler --version`);
      });
      out(`wrangler ${v.stdout.trim().split('\n').pop()}`);
      let who;
      try { who = await exec(c.whoami, { quiet: true }); } catch (e) { who = null; }
      const text = who ? `${who.stdout}\n${who.stderr}` : '';
      if (!who || /not authenticated|not logged in|you are not/i.test(text)) {
        throw new InstallError('You are not logged in to Cloudflare.\nRun:  npx wrangler login\n(or set CLOUDFLARE_API_TOKEN and CLOUDFLARE_ACCOUNT_ID), then re-run this installer.');
      }
      out('logged in to Cloudflare');
    });

    await step(2, 'Worker name and hostname', async () => {
      out(HOSTNAME_WARNING);
      let name = opts.name;
      if (!name) {
        name = (await deps.prompt.ask('Worker name [aegistor]: ')).trim() || 'aegistor';
        if (!NAME_RE.test(name)) throw new InstallError(`invalid worker name "${name}": use lowercase letters, digits and hyphens`);
      }
      if (!(await confirm(`Use "${name}" permanently as your instance's hostname name?`))) throw new InstallError('cancelled by user; nothing was changed');
      state.name = name;
      state.dbName = `${name}-db`;
      if (await deps.fs.exists(tomlPath)) {
        if (opts.yes) throw new InstallError(`${tomlPath} already exists and --yes never overwrites it. Move it or delete it, then re-run.`);
        if (!(await deps.prompt.confirm(`${tomlPath} already exists. Overwrite it?`))) throw new InstallError(`${tomlPath} exists; not overwritten. Nothing was changed.`);
        state.overwrite = true;
      }
    });

    const cmds = buildCommands({ worker, web, name: state.name, dbName: state.dbName });

    await step(3, 'Build the web app', async () => {
      await exec(cmds.build, { quiet: true });
      if (!(await deps.fs.exists(`${web}/dist`))) throw new InstallError(`build finished but ${web}/dist does not exist`);
    });

    await step(4, 'Create D1 database and apply schema', async () => {
      if (!state.dbId) {
        const r = await exec(cmds.d1Create);
        const m = UUID_RE.exec(`${r.stdout}\n${r.stderr}`);
        state.createdDb = true; // it exists on Cloudflare now, whether or not we could read the id
        if (!m) throw new InstallError('D1 database was created but its id could not be read from wrangler output. Find it with: npx wrangler d1 list, then re-run with --database-id <id>.');
        state.dbId = m[0];
      }
      await exec(cmds.d1Schema, { quiet: true });
    });

    await step(5, 'Write apps/worker/wrangler.toml', async () => {
      await deps.fs.writeFile(tomlPath, buildWranglerToml({ name: state.name, dbName: state.dbName, dbId: state.dbId }));
      state.tomlWritten = true;
      out(`wrote ${tomlPath}`);
    });

    const secret = b64url(deps.random(32));
    redactor.add(secret);
    await step(6, 'Generate and set TOKEN_SECRETS', async () => {
      const value = JSON.stringify({ k1: secret });
      redactor.add(value);
      await exec(cmds.secret, { quiet: true, input: value }); // value goes on stdin only
      state.secretSet = true;
      out('TOKEN_SECRETS set (value not shown or stored)');
    });

    let deployText = '';
    await step(7, 'Deploy', async () => {
      const r = await exec(cmds.deploy, { quiet: true });
      state.deployed = true;
      deployText = `${r.stdout}\n${r.stderr}`;
    });

    const url = (WORKERS_DEV_RE.exec(deployText) || [])[0];
    const sign = deps.signToken || defaultSignToken;
    if (opts.printToken) {
      let token;
      await step(8, 'Mint first device token (--print-token)', async () => {
        const sub = `dev_${b64url(deps.random(12))}`;
        token = await sign({ sub, scope: 'admin', role: 'user', kid: 'k1', exp: Math.floor(deps.now() / 1000) + TOKEN_LIFETIME_S }, secret);
        redactor.add(token);
      });
      out('');
      out('=== FIRST DEVICE TOKEN (shown ONCE) ===');
      out('This token is NOT stored anywhere and CANNOT be recovered. It expires in 23 hours.');
      out('Copy it now. If you lose it, rotate: re-run this installer (it sets a new secret and redeploys), which also');
      out('invalidates every token minted with the old secret.');
      deps.secretOut(token);
      out('=== END TOKEN ===');
    } else {
      let link;
      await step(8, 'Create one-time pairing link', async () => {
        if (!url) throw new InstallError('Deployed, but wrangler did not print a workers.dev URL, so a pairing link cannot be created. Find the URL in the Cloudflare dashboard (Workers & Pages), or re-run with --print-token.');
        if (typeof deps.fetch !== 'function') throw new InstallError('no network client available to create the pairing link; re-run with --print-token');
        const sub = `dev_${b64url(deps.random(12))}`;
        const boot = await sign({ sub, scope: 'admin', role: 'user', kid: 'k1', exp: Math.floor(deps.now() / 1000) + BOOTSTRAP_TOKEN_S }, secret);
        redactor.add(boot);
        let lastErr = 'no response';
        for (let i = 0; i < PAIR_ATTEMPTS && !link; i++) {
          if (i > 0) await (deps.sleep ? deps.sleep(PAIR_RETRY_MS) : new Promise((r) => setTimeout(r, PAIR_RETRY_MS)));
          let res;
          try {
            res = await deps.fetch(`${url}/v1/pair`, { method: 'POST', headers: { authorization: `Bearer ${boot}`, 'content-type': 'application/json' }, body: JSON.stringify({ scope: 'rw', ttlSeconds: PAIR_TTL_S }) });
          } catch (e) { lastErr = `network error (${redactor.redact(e && e.message ? e.message : e)})`; continue; }
          if (res.status === 401 || res.status === 403) throw new InstallError(`the new deployment rejected the pairing request (HTTP ${res.status}). Re-run with --print-token.`);
          if (res.status !== 201 && res.status !== 200) { lastErr = `HTTP ${res.status}`; continue; } // new deployments can take a few seconds to go live
          let b;
          try { b = await res.json(); } catch { throw new InstallError('the pairing response was not JSON. Re-run with --print-token.'); }
          if (!b || typeof b.code !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(b.code)) throw new InstallError('the pairing response had no valid code. Re-run with --print-token.');
          redactor.add(b.code);
          link = `${url}/#pair=${b.code}`;
        }
        if (!link) throw new InstallError(`could not create a pairing link after ${PAIR_ATTEMPTS} attempts (last: ${lastErr}). The Worker is deployed; re-run with --print-token to get a raw token instead.`);
        redactor.add(link);
      });
      out('');
      out('=== PAIRING LINK (shown ONCE) ===');
      out('Open it in your browser. It is valid for 60 minutes and works ONCE; it is not stored anywhere.');
      out('It gives this device API access only. It carries NO encryption keys: you still set up (or unlock with) a passkey,');
      out('passphrase and recovery key. Treat the link like a password until it is used; do not paste it into chats or tickets.');
      deps.secretOut(link);
      out('=== END LINK ===');
      const adminSub = `dev_${b64url(deps.random(12))}`;
      const adminToken = await sign({ sub: adminSub, scope: 'admin', role: 'user', kid: 'k1', exp: Math.floor(deps.now() / 1000) + TOKEN_LIFETIME_S }, secret);
      redactor.add(adminToken);
      out('');
      out('=== ADMIN TOKEN (shown ONCE, separate from the link) ===');
      out('You need this admin token to use "Add a device" in the web app (only an admin token can create pairing links).');
      out('Store it in a password manager NOW: it is not saved anywhere and cannot be recovered. It expires in 23 hours');
      out('(the verifier caps every token at 24 h; there is no shorter admin-specific lifetime). Anyone holding it has full');
      out('API access to your server, but it carries no encryption keys. Do not paste it into chats or tickets.');
      deps.secretOut(adminToken);
      out('=== END ADMIN TOKEN ===');
      out('If the link expires or is used and you have no admin token, re-run this installer (it rotates all secrets).');
    }

    await step(9, 'Done', async () => {
      out('');
      out(url ? `Your instance: ${url}` : 'Deployed. wrangler did not print a workers.dev URL; find it in the Cloudflare dashboard under Workers & Pages.');
      out('Next steps:');
      out(`  1. Open ${url || 'your Worker URL'} in a browser.`);
      out('  2. Complete onboarding (create your passkey / passphrase).');
      out('  3. SAVE YOUR RECOVERY KEY somewhere offline. It is the only way back in if passkeys are lost or the hostname changes.');
      out('  4. Do not rename the Worker or change its hostname.');
    });
    return 0;
  } catch (e) {
    return fail(e);
  }
}
