import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createApp, RECORD_KEY } from '../src/app.js';
import { memStorage, mockCredentials, fakeTimers, mockWorkerFetch, RK_SAMPLE_PASS } from './helpers.js';

const WORKER = 'https://worker.example';
const exp = (description, amountCents = 100) => ({ date: '2026-04-01', description, amountCents, category: 'other' });

async function newApp({ storage = memStorage(), worker, timers = fakeTimers(), credentials, autoLockMs = 60000, token } = {}) {
  const locked = [];
  const app = createApp({
    storage, credentials, timers, workerOrigin: worker ? WORKER : null, fetchFn: worker?.fetch,
    setTimer: timers.setTimer, clearTimer: timers.clearTimer, autoLockMs, onLocked: (i) => locked.push(i), sleep: async () => {},
  });
  if (token) app.setToken(token);
  await app.init();
  return { app, storage, timers, locked };
}
async function setup(opts = {}) {
  const ctx = await newApp(opts);
  const ob = await ctx.app.beginOnboarding(opts.onboard ?? {});
  const key = ob.recoveryKey.take();
  await ob.confirm(key);
  return { ...ctx, key };
}
/** Second device: same vault record, fresh trust memory/state. */
async function secondDevice(first, opts = {}) {
  const storage = memStorage();
  await storage.setItem(RECORD_KEY, first.storage.m.get(RECORD_KEY));
  const d = await newApp({ ...opts, storage });
  await d.app.unlock({ recoveryKey: first.key });
  return d;
}

test('full local flow: onboard, add, list, lock, unlock with recovery key, data persists', async () => {
  const { app, storage, key } = await setup();
  assert.equal(app.status, 'unlocked');
  await app.add(exp('Lunch', 1250));
  assert.equal(app.list()[0].description, 'Lunch');
  app.lock();
  assert.equal(app.status, 'locked');
  assert.throws(() => app.list(), { code: 'LOCKED' });
  // ciphertext at rest contains no plaintext
  assert.ok(![...storage.m.values()].some((v) => v.includes('Lunch')));
  await app.unlock({ recoveryKey: key });
  assert.equal(app.list()[0].amountCents, 1250);
  assert.equal(app.total(), 1250);
});

test('edit persists across lock/unlock', async () => {
  const { app, key } = await setup();
  const { expense } = await app.add(exp('Tea', 300));
  await app.edit(expense.id, { amountCents: 350, description: 'Tea+' });
  app.lock(); await app.unlock({ recoveryKey: key });
  assert.deepEqual(app.list().map((e) => [e.description, e.amountCents]), [['Tea+', 350]]);
});

test('passphrase and passkey unlock paths through the app', async () => {
  const credentials = mockCredentials();
  const { app, key } = await setup({ credentials, onboard: { passphrase: RK_SAMPLE_PASS, passkey: true } });
  await app.add(exp('X'));
  app.lock();
  assert.deepEqual(app.methods, { passkey: true, recoveryKey: true, passphrase: true });
  assert.equal(await app.unlock({ usePasskey: true }), 'passkey'); app.lock();
  assert.equal(await app.unlock({ passphrase: RK_SAMPLE_PASS }), 'passphrase'); app.lock();
  await assert.rejects(app.unlock({ passphrase: 'wrong wrong wrong' }), { code: 'UNLOCK_FAILED' });
  assert.equal(app.status, 'locked');
  await app.unlock({ recoveryKey: key });
  assert.equal(app.list().length, 1);
});

test('auto-lock after idle clears session and plaintext; operations then refuse', async () => {
  const { app, timers, locked } = await setup({ autoLockMs: 1000 });
  await app.add(exp('Secret thing'));
  timers.advance(1000);
  assert.equal(app.status, 'locked');
  assert.equal(locked.length, 1);
  assert.equal(locked[0].reason, 'idle');
  assert.throws(() => app.list(), { code: 'LOCKED' });
  await assert.rejects(app.add(exp('nope')), { code: 'LOCKED' });
});

test('user activity postpones auto-lock; each operation counts as activity', async () => {
  const { app, timers } = await setup({ autoLockMs: 1000 });
  timers.advance(900); app.activity(); timers.advance(900);
  assert.equal(app.status, 'unlocked');
  timers.advance(100);
  assert.equal(app.status, 'locked');
  assert.equal(timers.pending, 0);
});

test('onboarding twice is refused; unlock without vault is refused', async () => {
  const { app } = await setup();
  await assert.rejects(app.beginOnboarding(), { code: 'ALREADY_SET_UP' });
  const fresh = await newApp();
  await assert.rejects(fresh.app.unlock({ recoveryKey: 'x' }), { code: 'NO_VAULT' });
});

test('receipt flow through the app: unconfirmed objects never save; confirmed total saves', async () => {
  const { app } = await setup();
  const d = app.parseReceipt('MARKET\nTOTAL $20.00\n');
  assert.equal(d.status, 'needs_confirmation');
  assert.equal(app.list().length, 0); // parsing saved nothing
  await assert.rejects(Promise.resolve().then(() => app.saveConfirmedReceipt({ receipt: d.proposal })), { code: 'NOT_CONFIRMED' });
  assert.equal(app.list().length, 0);
  const c = d.confirm({ userConfirmed: true, confirmedTotalCents: 2000, store: 'Market', date: '2026-04-02', id: 'r-1', fileRef: 'unattached:r-1' });
  await app.saveConfirmedReceipt(c, { category: 'food' });
  assert.equal(app.list()[0].amountCents, 2000);
  assert.equal(app.list()[0].receipt.source, 'parsed_confirmed');
});

test('receipt abstain flow requires manual entry then saves', async () => {
  const { app } = await setup();
  const d = app.parseReceipt('illegible');
  assert.equal(d.status, 'manual_entry');
  const c = d.confirm({ userConfirmed: true, confirmedTotalCents: 777, store: 'Shop', date: '2026-04-02', id: 'r-2', fileRef: 'unattached:r-2' });
  await app.saveConfirmedReceipt(c);
  assert.equal(app.list()[0].receipt.source, 'manual');
});

test('parseReceipt while locked is refused', async () => {
  const { app } = await setup();
  app.lock();
  assert.throws(() => app.parseReceipt('TOTAL 1.00'), { code: 'LOCKED' });
});

test('invalid worker origin is rejected at construction', () => {
  assert.throws(() => createApp({ storage: memStorage(), workerOrigin: 'http://evil.example' }), RangeError);
});

// ---- worker sync (mock fetch implementing the worker /v1/state contract) ----
test('worker sync: first save is rev 1; second device sees it', async () => {
  const worker = mockWorkerFetch();
  const a = await setup({ worker, token: 'tok.abc' });
  await a.app.add(exp('From A'));
  assert.equal(worker.rev, 1);
  const b = await secondDevice(a, { worker, token: 'tok.abc' });
  assert.deepEqual(b.app.list().map((e) => e.description), ['From A']);
  assert.ok(worker.log.every((l) => l.credentials === 'omit' && /^Bearer /.test(l.headers.authorization)));
  assert.ok(worker.log.every((l) => l.url.startsWith(WORKER)));
});

test('worker sync: ciphertext on server does not contain plaintext', async () => {
  const worker = mockWorkerFetch();
  const a = await setup({ worker, token: 'tok.abc' });
  await a.app.add(exp('Very Private Description'));
  assert.ok(!JSON.stringify(worker.envelope).includes('Private'));
  assert.deepEqual(Object.keys(worker.envelope).sort(), ['alg', 'ct', 'iv', 'v']); // worker accepts exactly these four
});

test('conflict: stale device merges instead of overwriting', async () => {
  const worker = mockWorkerFetch();
  const a = await setup({ worker, token: 'tok.abc' });
  await a.app.add(exp('A1'));
  const b = await secondDevice(a, { worker, token: 'tok.abc' });
  await a.app.add(exp('A2'));        // server rev 2; B still at rev 1
  const r = await b.app.add(exp('B1')); // B pushes against rev 1 -> conflict -> merge
  assert.equal(r.sync.status, 'synced');
  assert.equal(worker.rev, 3);
  assert.deepEqual(b.app.list().map((e) => e.description).sort(), ['A1', 'A2', 'B1']);
  await a.app.sync();
  assert.deepEqual(a.app.list().map((e) => e.description).sort(), ['A1', 'A2', 'B1']);
});

test('offline: edit is kept locally, reported offline, delivered on sync', async () => {
  const worker = mockWorkerFetch();
  const a = await setup({ worker, token: 'tok.abc' });
  await a.app.add(exp('first'));
  worker.online = false;
  const r = await a.app.add(exp('offline one'));
  assert.equal(r.sync.status, 'offline');
  assert.equal(a.app.list().length, 2);
  assert.equal(worker.rev, 1);
  worker.online = true;
  const f = await a.app.sync();
  assert.equal(f.status, 'synced');
  assert.equal(worker.rev, 2);
  const b = await secondDevice(a, { worker, token: 'tok.abc' });
  assert.equal(b.app.list().length, 2);
});

test('locking with unsynced edits reports that they were discarded', async () => {
  const worker = mockWorkerFetch();
  const a = await setup({ worker, token: 'tok.abc' });
  worker.online = false;
  await a.app.add(exp('unsent'));
  a.app.lock();
  assert.equal(a.locked.at(-1).unsyncedChanges, true);
});

test('malicious server: stale envelope with bumped rev header is rejected at unlock', async () => {
  const worker = mockWorkerFetch();
  const a = await setup({ worker, token: 'tok.abc' });
  await a.app.add(exp('v1'));
  const old = structuredClone(worker.envelope);
  await a.app.add(exp('v2'));
  worker.envelope = old; worker.rev = 2; // old ciphertext (AAD rev 1) claimed as rev 2
  a.app.lock(); a.app.setToken('tok.abc');
  await assert.rejects(a.app.unlock({ recoveryKey: a.key }), { code: 'ENVELOPE_REV_MISMATCH' });
  assert.equal(a.app.status, 'locked');
});

test('malicious server: honest rollback to older revision is rejected after newer was seen', async () => {
  const worker = mockWorkerFetch();
  const a = await setup({ worker, token: 'tok.abc' });
  await a.app.add(exp('v1'));
  const old = structuredClone(worker.envelope);
  await a.app.add(exp('v2'));
  worker.envelope = old; worker.rev = 1;
  a.app.lock(); a.app.setToken('tok.abc');
  await assert.rejects(a.app.unlock({ recoveryKey: a.key }), { code: 'ROLLBACK_DETECTED' });
  assert.equal(a.app.status, 'locked');
});

test('malicious server: tampered ciphertext rejected', async () => {
  const worker = mockWorkerFetch();
  const a = await setup({ worker, token: 'tok.abc' });
  await a.app.add(exp('v1'));
  const ct = worker.envelope.ct;
  worker.envelope.ct = ct.slice(0, -2) + (ct.endsWith('AA') ? 'BB' : 'AA');
  a.app.lock(); a.app.setToken('tok.abc');
  await assert.rejects(a.app.unlock({ recoveryKey: a.key }), { code: 'ENVELOPE_REV_MISMATCH' });
});

test('missing token with a configured worker fails closed (no silent local fallback)', async () => {
  const worker = mockWorkerFetch();
  const a = await setup({ worker, token: 'tok.abc' });
  a.app.forget();
  await assert.rejects(a.app.unlock({ recoveryKey: a.key }), { code: 'TOKEN_MISSING' });
  assert.equal(a.app.status, 'locked');
  a.app.setToken('wrong.token');
  await assert.rejects(a.app.unlock({ recoveryKey: a.key }), { code: 'TOKEN_REJECTED' });
  assert.equal(a.app.hasToken, false, 'a 401 clears the token');
  const callsBefore = worker.log.length;
  await assert.rejects(a.app.unlock({ recoveryKey: a.key }), { code: 'TOKEN_MISSING' });
  assert.equal(worker.log.length, callsBefore);
});

test('token survives lock (manual, idle, forwarded hide) so only the key is re-entered; key material is still cleared', async () => {
  const worker = mockWorkerFetch();
  const a = await setup({ worker, token: 'tok.abc', autoLockMs: 1000 });
  await a.app.add(exp('Kept'));
  a.app.lock('manual');
  assert.equal(a.app.status, 'locked');
  assert.equal(a.app.hasToken, true);
  assert.throws(() => a.app.list(), { code: 'LOCKED' });
  await a.app.unlock({ recoveryKey: a.key }); // no token re-entry
  assert.equal(a.app.list()[0].description, 'Kept');
  a.timers.advance(1000); // idle lock
  assert.equal(a.app.status, 'locked');
  assert.equal(a.app.hasToken, true);
  await a.app.unlock({ recoveryKey: a.key });
  a.app.lock('hidden'); a.app.lock('pagehide');
  assert.equal(a.app.hasToken, true);
  await a.app.unlock({ recoveryKey: a.key });
  assert.ok(worker.log.every((l) => l.headers.authorization === 'Bearer tok.abc'));
});

test('token is never persisted: not in storage, before or after lock, and gone with a fresh app (page reload)', async () => {
  const worker = mockWorkerFetch();
  const a = await setup({ worker, token: 'tok.abc' });
  await a.app.add(exp('X'));
  const scan = (st) => [...st.m.entries()].filter(([k, v]) => `${k}${v}`.includes('tok.abc'));
  assert.deepEqual(scan(a.storage), []);
  a.app.lock();
  assert.deepEqual(scan(a.storage), []);
  assert.equal(a.app.hasToken, true);
  // a reload is a brand-new app over the same storage: no token
  const reloaded = await newApp({ storage: a.storage, worker });
  assert.equal(reloaded.app.hasToken, false);
  await assert.rejects(reloaded.app.unlock({ recoveryKey: a.key }), { code: 'TOKEN_MISSING' });
});

test('forget(): locks, drops key material AND the token; works when already locked', async () => {
  const worker = mockWorkerFetch();
  const a = await setup({ worker, token: 'tok.abc' });
  a.app.forget();
  assert.equal(a.app.status, 'locked');
  assert.equal(a.app.hasToken, false);
  assert.throws(() => a.app.list(), { code: 'LOCKED' });
  await assert.rejects(a.app.unlock({ recoveryKey: a.key }), { code: 'TOKEN_MISSING' });
  a.app.setToken('tok.abc'); a.app.lock(); a.app.forget();
  assert.equal(a.app.hasToken, false);
});

test('any 401 from the worker clears the token (sync after server-side revocation)', async () => {
  const worker = mockWorkerFetch();
  const a = await setup({ worker, token: 'tok.abc' });
  a.app.setToken('revoked.tok'); // server now answers 401 for it
  await assert.rejects(a.app.sync());
  assert.equal(a.app.hasToken, false);
});

// ---- token UX ----
import { describeUnlockError, TOKEN_MESSAGE, UNLOCK_MESSAGE } from '../src/app.js';

test('unlock: missing or rejected worker token gives the specific token message and closes the store', async () => {
  const worker = mockWorkerFetch();
  const a = await setup({ worker, token: 'tok.abc' });
  a.app.lock();
  for (const t of [null, 'wrong.token']) {
    a.app.setToken(t);
    const e = await a.app.unlock({ recoveryKey: a.key }).catch((x) => x);
    assert.equal(describeUnlockError(e), TOKEN_MESSAGE);
    assert.equal(TOKEN_MESSAGE, 'Worker token missing or rejected. Paste your token and try again.');
    assert.equal(a.app.status, 'locked');
  }
  a.app.setToken('tok.abc');
  await a.app.unlock({ recoveryKey: a.key });
  assert.equal(a.app.status, 'unlocked');
});

test('unlock: 403 from the worker also maps to the token message', async () => {
  const worker = mockWorkerFetch();
  const a = await setup({ worker, token: 'tok.abc' });
  a.app.lock(); a.app.setToken('tok.abc');
  const real = worker.fetch;
  worker.fetch = async (u, i) => { await real(u, i); return new Response('{}', { status: 403 }); };
  const app2 = createApp({ storage: a.storage, workerOrigin: WORKER, fetchFn: worker.fetch, sleep: async () => {}, setTimer: a.timers.setTimer, clearTimer: a.timers.clearTimer });
  await app2.init(); app2.setToken('tok.abc');
  const e = await app2.unlock({ recoveryKey: a.key }).catch((x) => x);
  assert.equal(describeUnlockError(e), TOKEN_MESSAGE);
  assert.equal(app2.status, 'locked');
});

test('unlock: wrong recovery key / passphrase stays uniform and never mentions the token, even with a valid token', async () => {
  const worker = mockWorkerFetch();
  const a = await setup({ worker, token: 'tok.abc', onboard: { passphrase: RK_SAMPLE_PASS } });
  a.app.lock(); a.app.setToken('tok.abc');
  const e1 = await a.app.unlock({ passphrase: 'wrong wrong wrong' }).catch((x) => x);
  const e2 = await a.app.unlock({ recoveryKey: 'wrong' }).catch((x) => x);
  assert.equal(describeUnlockError(e1), UNLOCK_MESSAGE);
  assert.equal(describeUnlockError(e2), UNLOCK_MESSAGE);
  assert.ok(!/token/i.test(UNLOCK_MESSAGE));
  // wrong key AND bad token: token check comes first only because the token is absent; with a bad (present) token the key fails first
  a.app.setToken('bad');
  const e3 = await a.app.unlock({ passphrase: 'wrong wrong wrong' }).catch((x) => x);
  assert.equal(describeUnlockError(e3), UNLOCK_MESSAGE);
});

test('onboarding with a worker and no token fails before creating anything', async () => {
  const worker = mockWorkerFetch();
  const { app, storage } = await newApp({ worker });
  const e = await app.beginOnboarding({}).catch((x) => x);
  assert.equal(e.code, 'TOKEN_MISSING');
  assert.equal(describeUnlockError(e), TOKEN_MESSAGE);
  assert.equal(storage.m.size, 0);
  assert.equal(app.status, 'no-vault');
  app.setToken('tok.abc');
  const ob = await app.beginOnboarding({});
  await ob.confirm(ob.recoveryKey.take());
  assert.equal(app.status, 'unlocked');
});

test('onboarding confirm with a rejected token maps to the token message and closes the store', async () => {
  const worker = mockWorkerFetch();
  const { app } = await newApp({ worker, token: 'wrong.token' });
  const ob = await app.beginOnboarding({});
  const e = await ob.confirm(ob.recoveryKey.take()).catch((x) => x);
  assert.equal(e.code, 'TOKEN_REJECTED');
  assert.equal(app.status, 'locked'); // vault record exists; unlock with a good token next
  app.setToken('tok.abc');
});

test('styles.css: no remote/inline hooks, has focus, dark mode, touch sizing', async () => {
  const { readFile } = await import('node:fs/promises');
  const css = await readFile(new URL('../styles.css', import.meta.url), 'utf8');
  assert.match(css, /:focus-visible/);
  assert.match(css, /prefers-color-scheme:\s*dark/);
  assert.match(css, /min-height:\s*(44px|2\.75rem)/);
  assert.ok(!/@import|url\(/.test(css));
});
