// SPDX-License-Identifier: Apache-2.0
import { createBridge, createFakeStore, createFakePolicy } from '../src/index.js';

/** Direct (no stream) driver around handleMessage. */
export function direct(over = {}) {
  const store = over.store ?? createFakeStore();
  const policy = over.policy ?? createFakePolicy();
  const bridge = createBridge({ agentId: 'agent-1', store, policy, ...over });
  let id = 1;
  const rpc = (method, params) => bridge.handleMessage({ jsonrpc: '2.0', id: id++, method, params });
  return {
    bridge, store, policy, rpc,
    async init() { await rpc('initialize', {}); await bridge.handleMessage({ jsonrpc: '2.0', method: 'notifications/initialized' }); },
    call: (name, args) => rpc('tools/call', { name, arguments: args }),
  };
}
export const body = (r) => r.result.structuredContent;
export const addArgs = (o = {}) => ({ idempotency_key: 'key-00000001', id: 'n1', date: '2026-03-01', amount_cents: 500, category: 'Dining', merchant: 'Test Diner', ...o });
