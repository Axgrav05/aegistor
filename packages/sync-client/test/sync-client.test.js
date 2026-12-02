// SPDX-License-Identifier: Apache-2.0
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  SyncClient,
  Conflict,
  Network,
  Unauthorized,
  PreconditionRequired,
  TooLarge,
  RollbackDetected,
  TrustJumpError,
  MergeRequired,
  RetriesExhausted,
  InvalidResponse,
  digestEnvelope,
  codeOf,
} from '../src/index.js';
import { createFakeServer, createMemory, envelope } from './fake-server.js';

const merge = async (remote, local) => ({ ...local, ct: `${local.ct}+${remote.ct}` });
const noSleep = async () => {};

function setup({ server = createFakeServer({ envelope: envelope('seed') }), memory = createMemory(), mergeFn = merge, maxAttempts, sleeps = [] } = {}) {
  const client = new SyncClient({
    transport: server,
    memory,
    merge: mergeFn,
    maxAttempts,
    backoff: { random: () => 0.5 },
    sleep: async (ms) => {
      sleeps.push(ms);
    },
  });
  return { client, server, memory, sleeps };
}

async function expectReject(promise, code) {
  await assert.rejects(promise, (err) => codeOf(err) === code, `expected code ${code}`);
}

test('normal sync: push advances server and trust state', async () => {
  const { client, server, memory } = setup();
  await client.get();
  const local = envelope('local-1');
  const res = await client.push({ envelope: local, baseRev: 1 });

  assert.equal(res.rev, 2);
  assert.equal(res.attempts, 1);
  assert.deepEqual(server.envelope, local);
  assert.deepEqual(memory.state, { lastSeenRev: 2, digest: await digestEnvelope(local) });
});

test('push without baseRev is rejected with a typed error and sends nothing', async () => {
  const { client, server } = setup();
  await expectReject(client.push({ envelope: envelope('x') }), 'BASE_REV_REQUIRED');
  await expectReject(client.push(envelope('x')), 'BASE_REV_REQUIRED');
  await expectReject(client.push({ envelope: envelope('x'), baseRev: '1' }), 'BASE_REV_REQUIRED');
  assert.equal(server.log.puts.length, 0);
  assert.equal(server.log.gets, 0);
});

test('stale write: conflict, refetch, merge, retry succeeds', async () => {
  const { client, server, memory } = setup();
  await client.get();
  let bumped = false;
  server.beforePut = () => {
    if (!bumped) {
      bumped = true;
      server.externalWrite(envelope('other-device'));
    }
  };
  const local = envelope('local');
  const seenMerge = [];
  const mergeFn = async (remote, l) => {
    seenMerge.push({ remote, local: l });
    return merge(remote, l);
  };
  const client2 = new SyncClient({ transport: server, memory, merge: mergeFn, sleep: noSleep });

  const res = await client2.push({ envelope: local, baseRev: 1 });

  assert.equal(res.attempts, 2);
  assert.equal(res.rev, 3);
  assert.deepEqual(seenMerge, [{ remote: envelope('other-device'), local }]);
  assert.deepEqual(server.envelope, { ...local, ct: 'ct-local+ct-other-device' });
  assert.equal(server.log.puts[0].ifMatchRev, 1);
  assert.equal(server.log.puts[1].ifMatchRev, 2);
  assert.equal(memory.state.lastSeenRev, 3);
});

test('conflict without merge callback throws MergeRequired and leaves trust alone', async () => {
  const server = createFakeServer({ envelope: envelope('seed') });
  const memory = createMemory();
  const client = new SyncClient({ transport: server, memory, sleep: noSleep });
  await client.get();
  const before = memory.state;
  server.beforePut = () => server.externalWrite(envelope('other'));

  const err = await client.push({ envelope: envelope('local'), baseRev: 1 }).catch((e) => e);
  assert.ok(err instanceof MergeRequired);
  assert.equal(err.currentRev, 2);
  assert.deepEqual(memory.state, before);
});

test('rollback to older rev is rejected and trust state is not changed', async () => {
  const { client, server, memory } = setup();
  await client.push({ envelope: envelope('v2'), baseRev: 1 });
  await client.push({ envelope: envelope('v3'), baseRev: 2 });
  assert.equal(memory.state.lastSeenRev, 3);
  const before = memory.state;

  server.setState(2, envelope('old'));
  const err = await client.get().catch((e) => e);
  assert.ok(err instanceof RollbackDetected);
  assert.equal(err.reason, 'older-revision');
  assert.equal(err.serverRev, 2);
  assert.equal(err.lastSeenRev, 3);
  assert.deepEqual(memory.state, before);

  await expectReject(client.push({ envelope: envelope('try-write'), baseRev: 3 }), 'ROLLBACK_DETECTED');
  assert.equal(server.log.puts.length, 3, 'only the conflicting attempt was sent; no merged write after rollback detection');
});

test('same rev with different content is rejected', async () => {
  const { client, server, memory } = setup();
  await client.push({ envelope: envelope('v2'), baseRev: 1 });
  const before = memory.state;

  server.setState(2, envelope('swapped'));
  const err = await client.get().catch((e) => e);
  assert.ok(err instanceof RollbackDetected);
  assert.equal(err.reason, 'same-revision-different-content');
  assert.deepEqual(memory.state, before);
});

test('same rev with identical content is accepted', async () => {
  const { client, memory } = setup();
  await client.push({ envelope: envelope('v2'), baseRev: 1 });
  const saves = memory.saves.length;
  const snap = await client.get();
  assert.equal(snap.rev, 2);
  assert.equal(memory.saves.length, saves, 'no trust write when nothing advanced');
});

test('428 PreconditionRequired is surfaced, not retried, trust unchanged', async () => {
  const { client, server, memory } = setup();
  await client.get();
  const before = memory.state;
  server.failNext('put', new PreconditionRequired());

  await expectReject(client.push({ envelope: envelope('x'), baseRev: 1 }), 'PRECONDITION_REQUIRED');
  assert.equal(server.log.puts.length, 1);
  assert.deepEqual(memory.state, before);
});

test('413 TooLarge is surfaced, not retried, trust unchanged', async () => {
  const server = createFakeServer({ envelope: envelope('seed'), maxBytes: 64 });
  const { client, memory } = setup({ server });
  await client.get();
  const before = memory.state;

  await expectReject(client.push({ envelope: envelope('x'.repeat(200)), baseRev: 1 }), 'TOO_LARGE');
  assert.equal(server.log.puts.length, 1);
  assert.deepEqual(memory.state, before);
});

test('retry limit: endless conflicts stop after maxAttempts with backoff between tries', async () => {
  const sleeps = [];
  const { client, server, memory } = setup({ maxAttempts: 3, sleeps });
  await client.get();
  const before = memory.state;
  server.beforePut = () => server.externalWrite(envelope(`churn-${server.rev}`));

  const err = await client.push({ envelope: envelope('local'), baseRev: 1 }).catch((e) => e);
  assert.ok(err instanceof RetriesExhausted);
  assert.equal(err.attempts, 3);
  assert.equal(server.log.puts.length, 3);
  assert.equal(sleeps.length, 2, 'no sleep after the final attempt');
  // Trust moved only through accepted reads (revs 2 and 3 were fetched during
  // merge). The final write was never acknowledged, so rev 4 is not trusted.
  assert.equal(memory.state.lastSeenRev, 3);
  assert.notDeepEqual(memory.state, before);
});

test('network error during put propagates, trust not advanced', async () => {
  const { client, server, memory } = setup();
  await client.get();
  const before = memory.state;
  server.failNext('put', new Network());

  await expectReject(client.push({ envelope: envelope('x'), baseRev: 1 }), 'NETWORK');
  assert.deepEqual(memory.state, before);
});

test('unauthorized on get propagates and does not touch trust', async () => {
  const { client, server, memory } = setup();
  await client.get();
  const before = memory.state;
  server.failNext('get', new Unauthorized());

  await expectReject(client.get(), 'UNAUTHORIZED');
  assert.deepEqual(memory.state, before);
});

test('failed trust save blocks acceptance of the snapshot', async () => {
  const memory = createMemory(null, { failSave: true });
  const { client } = setup({ memory });
  await assert.rejects(client.get(), /storage unavailable/);
  assert.equal(memory.saves.length, 0);
});

test('malformed snapshot from transport is rejected', async () => {
  const transport = {
    get: async () => ({ rev: -1, envelope: {} }),
    put: async () => ({ rev: 1 }),
  };
  const client = new SyncClient({ transport, memory: createMemory(), sleep: noSleep });
  await assert.rejects(client.get(), InvalidResponse);
});

test('corrupt stored trust state refuses to continue', async () => {
  const memory = createMemory({ lastSeenRev: 'two', digest: null });
  const { client } = setup({ memory });
  await expectReject(client.get(), 'TRUST_STATE_CORRUPT');
});

test('KNOWN BLIND SPOT: first use (no stored trust) accepts any revision', async () => {
  // A fresh device has no lastSeenRev, so it cannot tell a genuine old
  // envelope from a rolled-back one. This test documents that the client
  // accepts whatever the server serves on first use. Mitigation belongs
  // outside this module (e.g. the owner's other devices or a key-bound
  // revision in the AAD). Do not "fix" this silently.
  const server = createFakeServer({ envelope: envelope('ancient') });
  server.setState(1, envelope('ancient'));
  const { client, memory } = setup({ server, memory: createMemory() });
  const snap = await client.get();
  assert.equal(snap.rev, 1);
  assert.equal(memory.state.lastSeenRev, 1);
});

test('digestEnvelope is independent of key order', async () => {
  const a = await digestEnvelope({ v: 1, alg: 'x', iv: 'i', ct: 'c' });
  const b = await digestEnvelope({ ct: 'c', iv: 'i', alg: 'x', v: 1 });
  assert.equal(a, b);
  assert.notEqual(a, await digestEnvelope({ v: 1, alg: 'x', iv: 'i', ct: 'd' }));
});

// ---- regression tests for the review findings ----

test('REGRESSION stale base: server moved after the caller read -> CONFLICT + merge, remote not overwritten', async () => {
  const { client, server } = setup();
  const snap = await client.get(); // caller builds local edit from rev 1
  server.externalWrite(envelope('remote-edit')); // server moves before push
  const local = envelope('stale-local');
  const res = await client.push({ envelope: local, baseRev: snap.rev });

  assert.equal(server.log.puts[0].ifMatchRev, 1, 'first PUT carries the caller baseRev, not a fresh read');
  assert.equal(res.attempts, 2, 'conflict was surfaced and merged');
  assert.equal(server.envelope.ct, 'ct-stale-local+ct-remote-edit', 'remote change merged, not clobbered');
});

test('REGRESSION stale base without merge callback throws MergeRequired', async () => {
  const server = createFakeServer({ envelope: envelope('seed') });
  const client = new SyncClient({ transport: server, memory: createMemory(), sleep: noSleep });
  const snap = await client.get();
  server.externalWrite(envelope('remote-edit'));
  await assert.rejects(client.push({ envelope: envelope('l'), baseRev: snap.rev }), MergeRequired);
  assert.deepEqual(server.envelope, envelope('remote-edit'));
});

test('REGRESSION concurrent get() calls never regress trust (slow stale read is not a rollback)', async () => {
  const server = createFakeServer({ envelope: envelope('seed') });
  const memory = createMemory();
  const client = new SyncClient({ transport: server, memory, sleep: noSleep });
  await client.get(); // trust rev 1
  server.externalWrite(envelope('r2'));

  // Slow read A observes rev 2, then is held; fast read B observes rev 3.
  let releaseA;
  const held = new Promise((r) => (releaseA = r));
  const realGet = server.get.bind(server);
  const staleRev2 = await realGet(); // what slow read A saw on the wire
  let call = 0;
  const transport = {
    put: server.put.bind(server),
    async get() {
      if (call++ === 0) {
        await held; // A is slow and returns the old rev-2 snapshot
        return staleRev2;
      }
      return realGet();
    },
  };
  const c2 = new SyncClient({ transport, memory, sleep: noSleep });
  const a = c2.get();
  server.externalWrite(envelope('r3'));
  const b = c2.get();
  await b;
  assert.equal(memory.state.lastSeenRev, 3);
  releaseA();
  const snapA = await a; // stale-but-legit read: must not throw or regress
  assert.equal(snapA.rev, 2);
  assert.equal(memory.state.lastSeenRev, 3, 'trust did not regress');
  // A genuine rollback to rev 2 is still caught afterwards.
  server.setState(2, envelope('r2'));
  await expectReject(c2.get(), 'ROLLBACK_DETECTED');
});

test('REGRESSION racing trust writers: a lower rev can never overwrite a higher one', async () => {
  const server = createFakeServer({ envelope: envelope('seed') });
  server.setState(5, envelope('r5'));
  const memory = createMemory({ lastSeenRev: 4, digest: 'x' });
  const c = new SyncClient({ transport: server, memory, sleep: noSleep });
  // Interleave: two clients on the same memory (simulating two tabs, no lock).
  const c2 = new SyncClient({ transport: server, memory, sleep: noSleep });
  await Promise.all([c.get(), c2.get()]);
  server.setState(6, envelope('r6'));
  await Promise.all([c.get(), c2.get()]);
  server.setState(5, envelope('r5'));
  assert.equal(memory.state.lastSeenRev, 6);
  await expectReject(c.get(), 'ROLLBACK_DETECTED');
  assert.equal(memory.state.lastSeenRev, 6);
});

test('REGRESSION memory compare-and-set conflict is retried, and lower rev is refused by memory', async () => {
  const server = createFakeServer({ envelope: envelope('seed') });
  const memory = createMemory({ lastSeenRev: 1, digest: await digestEnvelope(envelope('seed')) });
  // Another tab writes trust between our load and our save.
  let once = true;
  const realSave = memory.save.bind(memory);
  memory.save = async (next, opts) => {
    if (once) {
      once = false;
      await realSave({ lastSeenRev: 9, digest: 'other' });
    }
    return realSave(next, opts);
  };
  server.setState(3, envelope('r3'));
  const c = new SyncClient({ transport: server, memory, sleep: noSleep });
  const snap = await c.get(); // CAS conflict retried; read of rev 3 is not a rollback vs floor 1
  assert.equal(snap.rev, 3);
  assert.equal(memory.state.lastSeenRev, 9, 'tab-written higher rev survived');
});

test('REGRESSION cross-tab lock hook wraps trust critical sections', async () => {
  const server = createFakeServer({ envelope: envelope('seed') });
  let held = 0;
  let maxHeld = 0;
  const lock = async (fn) => {
    held++;
    maxHeld = Math.max(maxHeld, held);
    try {
      return await fn();
    } finally {
      held--;
    }
  };
  const c = new SyncClient({ transport: server, memory: createMemory(), lock, sleep: noSleep });
  await Promise.all([c.get(), c.get(), c.get()]);
  assert.equal(maxHeld, 1);
});

test('REGRESSION rev jump over maxRevJump throws TrustJumpError and trust is untouched', async () => {
  const server = createFakeServer({ envelope: envelope('seed') });
  const memory = createMemory();
  const c = new SyncClient({ transport: server, memory, sleep: noSleep });
  await c.get();
  const before = memory.state;
  server.setState(1e15, envelope('poison'));
  const err = await c.get().catch((e) => e);
  assert.ok(err instanceof TrustJumpError);
  assert.deepEqual(memory.state, before);
  server.setState(1001, envelope('ok-edge'));
  assert.equal((await c.get()).rev, 1001, 'jump of exactly maxRevJump is allowed');
});

test('REGRESSION acceptJump can approve a large jump; maxRevJump configurable', async () => {
  const server = createFakeServer({ envelope: envelope('seed') });
  const infos = [];
  const memory = createMemory();
  const c = new SyncClient({
    transport: server,
    memory,
    maxRevJump: 10,
    acceptJump: (info) => (infos.push(info), true),
    sleep: noSleep,
  });
  await c.get();
  server.setState(500, envelope('big'));
  await c.get();
  assert.equal(memory.state.lastSeenRev, 500);
  assert.deepEqual(infos, [{ lastSeenRev: 1, serverRev: 500, jump: 499 }]);
  const strict = new SyncClient({ transport: server, memory: createMemory({ lastSeenRev: 1, digest: 'd' }), maxRevJump: 10, acceptJump: () => false });
  await expectReject(strict.get(), 'TRUST_JUMP');
});

test('REGRESSION verifyEnvelopeRev hook rejects mismatched AAD rev before trust advances', async () => {
  const server = createFakeServer({ envelope: envelope('seed') });
  const memory = createMemory();
  const calls = [];
  const c = new SyncClient({
    transport: server,
    memory,
    verifyEnvelopeRev: (env, rev) => (calls.push(rev), env.iv === 'iv-seed-0'),
    sleep: noSleep,
  });
  await c.get();
  assert.deepEqual(calls, [1]);
  server.externalWrite(envelope('forged'));
  const before = memory.state;
  await expectReject(c.get(), 'ENVELOPE_REV_MISMATCH');
  assert.deepEqual(memory.state, before);
});

test('REGRESSION merge result must be exactly {v, alg, iv, ct} with string fields', async () => {
  const bad = [
    { v: 1, alg: 'a', iv: 'i' },
    { ...envelope('x'), extra: 'junk' },
    { ...envelope('x'), ct: 5 },
    { ...envelope('x'), iv: null },
    'nope',
  ];
  for (const result of bad) {
    const { client, server } = setup({ mergeFn: async () => result });
    const snap = await client.get();
    server.externalWrite(envelope('other'));
    await expectReject(client.push({ envelope: envelope('l'), baseRev: snap.rev }), 'INVALID_MERGE_RESULT');
    assert.equal(server.log.puts.length, 1, 'invalid merge output was never uploaded');
  }
});
