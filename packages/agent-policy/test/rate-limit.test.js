// SPDX-License-Identifier: Apache-2.0
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { checkSlidingWindow } from '../src/index.js';

test('first event in an empty window is allowed and stored', () => {
  assert.deepEqual(checkSlidingWindow([], 5000, { limit: 1, windowMs: 1000 }), {
    allowed: true,
    count: 1,
    retryAfterMs: 0,
    timestamps: [5000],
  });
});

test('denies at the limit and reports when the next slot opens', () => {
  const opts = { limit: 2, windowMs: 1000 };
  const denied = checkSlidingWindow([0, 500], 600, opts);
  assert.equal(denied.allowed, false);
  assert.equal(denied.count, 2);
  // kept[0] = 0 expires at t = 1000, so retry in 400 ms.
  assert.equal(denied.retryAfterMs, 400);
  assert.equal(checkSlidingWindow([0, 500], 600 + denied.retryAfterMs - 1, opts).allowed, false);
  assert.equal(checkSlidingWindow([0, 500], 600 + denied.retryAfterMs, opts).allowed, true);
});

test('an event exactly windowMs old no longer counts', () => {
  const r = checkSlidingWindow([0], 1000, { limit: 1, windowMs: 1000 });
  assert.equal(r.allowed, true);
  assert.deepEqual(r.timestamps, [1000]);
});

test('an event 1 ms inside the window still counts', () => {
  const r = checkSlidingWindow([1], 1000, { limit: 1, windowMs: 1000 });
  assert.equal(r.allowed, false);
  assert.equal(r.retryAfterMs, 1);
});

test('only expired events are pruned, and history is sorted', () => {
  // t=0 is exactly 1000 ms old at now=1000, so it is pruned; input is unsorted.
  const r = checkSlidingWindow([900, 100, 0], 1000, { limit: 5, windowMs: 1000 });
  assert.equal(r.allowed, true);
  assert.deepEqual(r.timestamps, [100, 900, 1000]);
});

test('limit 0 always denies with infinite retry', () => {
  const r = checkSlidingWindow([], 0, { limit: 0, windowMs: 1000 });
  assert.equal(r.allowed, false);
  assert.equal(r.retryAfterMs, Infinity);
});

test('invalid input is denied', () => {
  const bad = [
    [[], 0, { limit: -1, windowMs: 1000 }],
    [[], 0, { limit: 1.5, windowMs: 1000 }],
    [[], 0, { limit: 1, windowMs: 0 }],
    [[], 0, { limit: 1, windowMs: -5 }],
    [[], NaN, { limit: 1, windowMs: 1000 }],
    [['x'], 0, { limit: 1, windowMs: 1000 }],
    [null, 0, { limit: 1, windowMs: 1000 }],
  ];
  for (const [ts, now, opts] of bad) {
    const r = checkSlidingWindow(ts, now, opts);
    assert.equal(r.allowed, false);
    assert.equal(r.reason, 'invalid-input');
  }
});

test('does not mutate the caller array', () => {
  const history = [300, 100];
  checkSlidingWindow(history, 400, { limit: 5, windowMs: 1000 });
  assert.deepEqual(history, [300, 100]);
});
