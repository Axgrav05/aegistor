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

test('missing token with a configured worker fails closed (no silent local fallback); token cleared on lock', async () => {
  const worker = mockWorkerFetch();
  const a = await setup({ worker, token: 'tok.abc' });
  a.app.lock();
  await assert.rejects(a.app.unlock({ recoveryKey: a.key }), { code: 'UNAUTHORIZED' });
  assert.equal(a.app.status, 'locked');
  a.app.setToken('wrong.token');
  await assert.rejects(a.app.unlock({ recoveryKey: a.key }), { code: 'UNAUTHORIZED' });
  a.app.setToken('tok.abc');
  await a.app.unlock({ recoveryKey: a.key });
  a.app.lock();
  const callsBefore = worker.log.length;
  await assert.rejects(a.app.unlock({ recoveryKey: a.key }), { code: 'UNAUTHORIZED' }); // token was cleared by lock
  assert.equal(worker.log.length, callsBefore);
});
