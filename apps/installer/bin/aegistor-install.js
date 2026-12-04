#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Real side effects live here only. Logic and tests are in ../src/install.js.
import { spawn } from 'node:child_process';
import { existsSync } from 'node:fs';
import { writeFile, rm } from 'node:fs/promises';
import { randomFillSync } from 'node:crypto';
import { createInterface } from 'node:readline/promises';
import { fileURLToPath } from 'node:url';
import { main } from '../src/install.js';

const root = fileURLToPath(new URL('../../..', import.meta.url)).replace(/\/$/, '');

function run(cmd, args, { cwd, input } = {}) {
  return new Promise((resolve, reject) => {
    const p = spawn(cmd, args, { cwd, stdio: ['pipe', 'pipe', 'pipe'], shell: false });
    let stdout = ''; let stderr = '';
    p.stdout.on('data', (d) => { stdout += d; });
    p.stderr.on('data', (d) => { stderr += d; });
    p.on('error', reject);
    p.on('close', (code) => resolve({ code: code ?? 1, stdout, stderr }));
    p.stdin.on('error', () => {});
    p.stdin.end(input ?? '');
  });
}

const rl = () => createInterface({ input: process.stdin, output: process.stdout });
const ask = async (q) => { const r = rl(); try { return await r.question(q); } finally { r.close(); } };

const code = await main(process.argv.slice(2), {
  run,
  fs: { exists: async (p) => existsSync(p), writeFile: (p, c) => writeFile(p, c, { mode: 0o600 }), rm: (p) => rm(p, { force: true }) },
  prompt: { ask, confirm: async (q) => /^y(es)?$/i.test((await ask(`${q} [y/N] `)).trim()) },
  now: () => Date.now(),
  random: (n) => randomFillSync(new Uint8Array(n)),
  out: (s) => console.log(s),
  err: (s) => console.error(s),
  secretOut: (s) => console.log(s),
  fetch: (u, i) => fetch(u, i),
  sleep: (ms) => new Promise((r) => setTimeout(r, ms)),
  nodeVersion: process.version,
  paths: { root },
});
process.exitCode = code;
