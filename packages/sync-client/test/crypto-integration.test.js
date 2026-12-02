// SPDX-License-Identifier: Apache-2.0
// Real crypto-core envelopes + sync-client + fake server. Synthetic data only.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { SyncClient, EnvelopeRevMismatch, RollbackDetected } from '../src/index.js';
import { generateDek, encryptState, createEnvelopeOpener } from '../../crypto-core/src/index.js';
import { createFakeServer, createMemory } from './fake-server.js';

const enc = (s) => new TextEncoder().encode(s);
const ctx = { userId: 'u1', epoch: 0, version: 1 };
const seal = (dek, text, rev) => encryptState(dek, enc(text), { ...ctx, rev });
const mk = (server, memory, dek) =>
  new SyncClient({ transport: server, memory, openEnvelope: createEnvelopeOpener(dek, ctx), sleep: async () => {} });

test('first use: honest envelope at its true rev is accepted and trust persisted', async () => {
  const dek = await generateDek();
  const server = createFakeServer();
  server.setState(7, await seal(dek, 'a', 7));
  const memory = createMemory();
  const snap = await mk(server, memory, dek).get();
  assert.equal(snap.rev, 7);
  assert.equal(memory.state.lastSeenRev, 7);
});

test('first use: stale older envelope served with a bumped rev is rejected, no trust persisted', async () => {
  const dek = await generateDek();
  const server = createFakeServer();
  server.setState(9, await seal(dek, 'stale', 3)); // AAD rev 3, claimed 9
  const memory = createMemory();
  await assert.rejects(mk(server, memory, dek).get(), EnvelopeRevMismatch);
  assert.equal(memory.state, null);
});

test('stale envelope with bumped rev header rejected after prior trust too', async () => {
  const dek = await generateDek();
  const server = createFakeServer();
  const memory = createMemory();
  server.setState(5, await seal(dek, 'v5', 5));
  const client = mk(server, memory, dek);
  await client.get();
  server.setState(6, await seal(dek, 'old', 2));
  await assert.rejects(client.get(), EnvelopeRevMismatch);
  assert.equal(memory.state.lastSeenRev, 5);
});

test('rollback to older validly encrypted envelope (honest rev) rejected after newer seen', async () => {
  const dek = await generateDek();
  const server = createFakeServer();
  const memory = createMemory();
  const old = await seal(dek, 'old', 4);
  server.setState(4, old);
  server.setState(8, await seal(dek, 'new', 8));
  await mk(server, memory, dek).get();
  assert.equal(memory.state.lastSeenRev, 8);
  server.setState(4, old); // valid, authentic, but stale
  // fresh client instance sharing persisted trust (e.g. app restart)
  await assert.rejects(mk(server, memory, dek).get(), RollbackDetected);
  assert.equal(memory.state.lastSeenRev, 8);
});

test('wrong key / tampered ciphertext rejected', async () => {
  const dek = await generateDek();
  const server = createFakeServer();
  const e = await seal(dek, 'x', 2);
  server.setState(2, { ...e, ct: e.ct.slice(0, -2) + (e.ct.endsWith('AA') ? 'BB' : 'AA') });
  await assert.rejects(mk(server, createMemory(), dek).get(), EnvelopeRevMismatch);
  server.setState(2, e);
  await assert.rejects(mk(server, createMemory(), await generateDek()).get(), EnvelopeRevMismatch);
});

test('push: acknowledged rev must match the rev bound in the written envelope', async () => {
  const dek = await generateDek();
  const server = createFakeServer();
  server.setState(1, await seal(dek, 'a', 1));
  const memory = createMemory();
  const client = mk(server, memory, dek);
  await client.get();
  const ok = await client.push({ envelope: await seal(dek, 'b', 2), baseRev: 1 });
  assert.equal(ok.rev, 2);
  // envelope sealed for the wrong rev: server will ack rev 3, AAD says 9
  await assert.rejects(client.push({ envelope: await seal(dek, 'c', 9), baseRev: 2 }), EnvelopeRevMismatch);
  assert.equal(memory.state.lastSeenRev, 2);
});
