// SPDX-License-Identifier: Apache-2.0
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { SyncClient, backoffDelay, MergeRequired, Network, codeOf } from '../src/index.js';
import { createFakeServer, createMemory, envelope } from './fake-server.js';

test('backoffDelay: equal jitter bounds grow exponentially and cap at maxMs', () => {
  const low = { random: () => 0 };
  const high = { random: () => 1 };
  assert.equal(backoffDelay(1, low), 125);
  assert.equal(backoffDelay(2, low), 250);
  assert.equal(backoffDelay(3, low), 500);
  assert.equal(backoffDelay(1, high), 250);
  assert.equal(backoffDelay(2, high), 500);
  // Capped: 250 * 2^9 = 128000 -> 10000, lower bound 5000.
  assert.equal(backoffDelay(10, low), 5000);
  assert.equal(backoffDelay(10, high), 10000);
});

test('backoffDelay: jitter stays within [cap/2, cap)', () => {
  for (let i = 0; i < 200; i++) {
    const d = backoffDelay(3, { baseMs: 100, random: Math.random });
    assert.ok(d >= 200 && d < 400, `delay ${d} out of range`);
  }
});

test('backoffDelay rejects invalid attempt numbers', () => {
  assert.throws(() => backoffDelay(0), RangeError);
  assert.throws(() => backoffDelay(1.5), RangeError);
});

test('offline queue: enqueue, fail while offline (kept), then flush on recovery', async () => {
  const server = createFakeServer({ envelope: envelope('seed') });
  const memory = createMemory();
  const client = new SyncClient({ transport: server, memory, clock: () => 42, sleep: async () => {} });
  await client.get();

  assert.equal(await client.flush(), null, 'nothing pending yields null');
  client.enqueue(envelope('offline-write'), { baseRev: 1 });
  server.failNext('put', new Network());

  const offline = await client.flush();
  assert.equal(offline.status, 'offline');
  assert.equal(offline.queuedAt, 42);
  assert.ok(client.pending, 'pending write survives a network failure');

  const synced = await client.flush();
  assert.equal(synced.status, 'synced');
  assert.equal(synced.rev, 2);
  assert.equal(client.pending, null);
  assert.deepEqual(server.envelope, envelope('offline-write'));
});

test('offline queue: single slot, overwrite requires replace:true', () => {
  const client = new SyncClient({
    transport: createFakeServer({ envelope: envelope('seed') }),
    memory: createMemory(),
  });
  client.enqueue(envelope('a'), { baseRev: 1 });
  assert.throws(() => client.enqueue(envelope('b'), { baseRev: 1 }), (e) => codeOf(e) === 'PENDING_EXISTS');
  client.enqueue(envelope('b'), { baseRev: 1, replace: true });
  assert.deepEqual(client.pending.envelope, envelope('b'));
  client.discard();
  assert.equal(client.pending, null);
});

test('offline queue: flush keeps pending write when a conflict cannot be merged', async () => {
  const server = createFakeServer({ envelope: envelope('seed') });
  const client = new SyncClient({ transport: server, memory: createMemory(), sleep: async () => {} });
  await client.get();
  client.enqueue(envelope('queued'), { baseRev: 1 });
  server.beforePut = () => server.externalWrite(envelope('other'));

  await assert.rejects(client.flush(), MergeRequired);
  assert.deepEqual(client.pending.envelope, envelope('queued'));
});

test('REGRESSION enqueue requires baseRev', () => {
  const client = new SyncClient({ transport: createFakeServer({ envelope: envelope('seed') }), memory: createMemory() });
  assert.throws(() => client.enqueue(envelope('a')), (e) => codeOf(e) === 'BASE_REV_REQUIRED');
  assert.throws(() => client.enqueue(envelope('a'), {}), (e) => codeOf(e) === 'BASE_REV_REQUIRED');
});

test('REGRESSION flush does not drop a newer write enqueued (replace) during the await', async () => {
  const server = createFakeServer({ envelope: envelope('seed') });
  const client = new SyncClient({ transport: server, memory: createMemory(), sleep: async () => {} });
  client.enqueue(envelope('first'), { baseRev: 1 });
  server.beforePut = () => client.enqueue(envelope('second'), { baseRev: 1, replace: true });

  const res = await client.flush();
  assert.equal(res.status, 'synced');
  assert.deepEqual(server.envelope, envelope('first'));
  assert.deepEqual(client.pending.envelope, envelope('second'), 'newer pending write survives');
});

test('flush clears pending when entry unchanged', async () => {
  const server = createFakeServer({ envelope: envelope('seed') });
  const client = new SyncClient({ transport: server, memory: createMemory(), sleep: async () => {} });
  client.enqueue(envelope('only'), { baseRev: 1 });
  await client.flush();
  assert.equal(client.pending, null);
});
