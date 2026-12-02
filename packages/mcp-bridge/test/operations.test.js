// SPDX-License-Identifier: Apache-2.0
import test from 'node:test';
import assert from 'node:assert/strict';
import { TOOLS, TOOL_OP } from '../src/index.js';
import { TOOL_OPERATION, OPERATIONS, opForTool } from '../../anomaly-engine/src/index.js';
import { TOOL_SCOPE } from '../../agent-policy/src/index.js';

test('every bridge tool maps to a canonical shared operation, and the map has no stale entries', () => {
  for (const t of TOOLS) {
    assert.ok(OPERATIONS.includes(opForTool(t.name)), t.name);
    assert.equal(TOOL_OP.get(t.name), TOOL_OPERATION[t.name]);
  }
  assert.deepEqual(Object.keys(TOOL_OPERATION).sort(), TOOLS.map((t) => t.name).sort());
});

test('operation is consistent with the tool scope and write flag', () => {
  const fromScope = { 'read:summary': 'read', 'read:expenses': 'read', 'write:append': 'write', 'write:edit': 'edit', 'write:delete': 'delete', 'write:receipt': 'edit', export: 'export' };
  for (const t of TOOLS) {
    assert.equal(TOOL_OPERATION[t.name], fromScope[t.scope], t.name);
    assert.equal(t.write, ['write', 'edit', 'delete'].includes(TOOL_OPERATION[t.name]), t.name);
  }
});

test('agent-policy TOOL_SCOPE covers exactly the tools in the shared vocabulary', () => {
  assert.deepEqual(Object.keys(TOOL_SCOPE).sort(), Object.keys(TOOL_OPERATION).sort());
});

test('tools/list wire format is unchanged (no operation leak into schema)', () => {
  assert.ok(TOOLS.every((t) => !('operation' in t)));
});
