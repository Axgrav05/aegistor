// SPDX-License-Identifier: Apache-2.0
// Sanitised prompt text. Synthetic data only.
import test from 'node:test';
import assert from 'node:assert/strict';
import { visible, renderRequest } from '../src/index.js';

test('visible(): hidden, bidi, zero-width, separator and tag characters become <U+XXXX>', () => {
  assert.equal(visible('a\u202Eb'), 'a<U+202E>b');
  assert.equal(visible('a\u200Bb\u00ADc'), 'a<U+200B>b<U+00AD>c');
  assert.equal(visible('x\u0000y\ty\nz'), 'x<U+0000>y<U+0009>y<U+000A>z');
  assert.equal(visible('p\u2028q\u2029r'), 'p<U+2028>q<U+2029>r');
  assert.equal(visible('\u{E0041}'), '<U+E0041>');
  assert.equal(visible('plain text 123 - ok'), 'plain text 123 - ok');
  assert.equal(visible('caf\u00E9 \u4E2D\u6587'), 'caf\u00E9 \u4E2D\u6587', 'ordinary non-ASCII text is left alone');
});

test('visible(): long values are truncated and say how much was cut', () => {
  const s = visible('x'.repeat(500), 50);
  assert.equal(s, 'x'.repeat(50) + '...(+450 more)');
  assert.equal(visible(12345), '12345');
  assert.equal(visible(null), 'null');
});

test('renderRequest(): tool, scope, action and flattened arguments, all as plain text', () => {
  const r = renderRequest({ agentId: 'agent-1', tool: 'update_expense', scope: 'write:edit', args: { id: 'e1', patch: { amount_cents: 5, notes: 'hi' }, list: [1, 'two'] }, requestDigest: 'abcdef0123456789abcdef' });
  const t = r.lines.join('\n');
  assert.match(t, /Agent: agent-1/);
  assert.match(t, /Tool: update_expense/);
  assert.match(t, /Permission: write:edit/);
  assert.match(t, /id = "e1"/);
  assert.match(t, /patch\.amount_cents = 5/);
  assert.match(t, /patch\.notes = "hi"/);
  assert.match(t, /list\.0 = 1/);
  assert.match(t, /list\.1 = "two"/);
  assert.equal(r.requestId, 'abcdef012345');
  assert.equal(r.title, 'Approve update_expense?');
});

test('renderRequest(): a step-up request names the sensitive action', () => {
  const r = renderRequest({ agentId: 'a', tool: 'delete_expense', action: 'delete', args: { id: 'e1' }, requestDigest: '0'.repeat(64) });
  assert.equal(r.title, 'Confirm sensitive action: delete');
  assert.match(r.lines.join('\n'), /Sensitive action: delete/);
});

test('renderRequest(): hostile keys and values are neutralised, and size is bounded', () => {
  const args = {};
  for (let i = 0; i < 200; i++) args['k' + i] = 'v'.repeat(1000);
  args['evil\u202Ekey'] = 'x';
  const r = renderRequest({ agentId: 'a\u202Eb', tool: 't', args, requestDigest: 'd'.repeat(64) });
  const t = r.lines.join('\n');
  assert.doesNotMatch(t, /[\u202E]/u);
  assert.ok(r.lines.length <= 30, 'line count is capped, got ' + r.lines.length);
  assert.ok(t.length < 8000, 'total size is capped, got ' + t.length);
  assert.match(t, /more arguments not shown/);
});

test('renderRequest(): deeply nested data is cut off, and non-object args do not throw', () => {
  const deep = { a: { b: { c: { d: { e: 1 } } } } };
  assert.match(renderRequest({ agentId: 'a', tool: 't', args: deep, requestDigest: 'x' }).lines.join('\n'), /nested data omitted/);
  for (const bad of [null, undefined, 5, 'str', []]) assert.doesNotThrow(() => renderRequest({ agentId: 'a', tool: 't', args: bad, requestDigest: 'x' }));
});
