// SPDX-License-Identifier: Apache-2.0
// Connects the unlocked app to a local aegistor-mcp proxy (design option C): builds the real bridge over the real vault,
// with the human approval queue and the request-bound step-up as its hooks, and answers the proxy over the encrypted
// loopback link. The link lives only while the app is unlocked and visible: lock, hide or disconnect hangs up and denies
// every pending prompt. The pairing code is used once to open the link and is not stored.
import { createBridge } from '../../../packages/mcp-bridge/src/index.js';
import { connectTab } from '../../../packages/bridge-link/src/tab.js';
import { decodePairingCode } from '../../../packages/bridge-link/src/session.js';
import { policyFromVault, storeFromVault, stepupHookFromApp } from './bridge-adapters.js';

export class LinkError extends Error {
  constructor(code, message) { super(message); this.name = 'LinkError'; this.code = code; }
}

// Longer than the approval queue can take to drain, so the bridge never gives up on a prompt the user can still see.
const BRIDGE_APPROVE_TIMEOUT_MS = 5 * 60 * 1000;

/**
 * @param {{app: object, approvals: ReturnType<typeof import('./approvals.js').createApprovals>, now?: ()=>number,
 *   connect?: typeof connectTab, makeBridge?: typeof createBridge, onStatus?: (s:string, why?:string)=>void}} deps
 */
export function createLinkHost({ app, approvals, now = Date.now, connect = connectTab, makeBridge = createBridge, onStatus = () => {} }) {
  let active = null;

  function teardown(why) {
    const a = active;
    if (!a) return;
    active = null;
    a.unsubscribe();
    approvals.cancelAll(why);
    try { a.tab.close(); } catch { /* already closed */ }
  }

  return {
    get connected() { return !!active; },

    /**
     * @param {{port:number, code:string, agentId:string}} o
     * @returns {Promise<void>} resolves once the proxy has accepted the pairing
     */
    async connect({ port, code, agentId }) {
      if (active) throw new LinkError('ALREADY_CONNECTED', 'a link is already open; disconnect it first');
      if (!Number.isInteger(port) || port < 1024 || port > 65535) throw new LinkError('BAD_PORT', 'port must be 1024-65535');
      let secret;
      try { secret = decodePairingCode(code); } catch { throw new LinkError('BAD_CODE', 'that is not a valid pairing code'); }
      const agent = app.agents().find((a) => a.agentId === agentId);
      if (!agent || agent.status !== 'active') throw new LinkError('BAD_AGENT', 'choose an active agent');

      const ctx = app.bridgeContext(); // throws if locked
      const bridge = makeBridge({
        agentId,
        policy: policyFromVault({ getState: ctx.getState, agentId, now, trusted: ctx.trusted }),
        store: storeFromVault({ getState: ctx.getState, save: ctx.save, now }),
        approve: approvals.hook,
        stepup: stepupHookFromApp((a) => app.confirmSensitive(a)),
        approveTimeoutMs: BRIDGE_APPROVE_TIMEOUT_MS,
        now,
      });

      const entry = { tab: null, unsubscribe: () => {} };
      active = entry;
      entry.unsubscribe = app.onLock((reason) => { onStatus('closed', `app locked (${reason})`); teardown('locked'); });
      try {
        entry.tab = connect({
          url: `ws://127.0.0.1:${port}/`,
          secret,
          handleLine: (line) => bridge.handleLine(line),
          onStatus: (s, why) => { onStatus(s, why); if (s === 'closed') teardown('disconnected'); },
        });
        await entry.tab.ready;
      } catch (e) {
        teardown('failed');
        throw new LinkError('CONNECT_FAILED', e?.message ? String(e.message) : 'could not connect to the proxy');
      }
    },

    /** Hang up now (the user pressed Disconnect, or the tab was hidden). */
    disconnect(why = 'disconnected') { teardown(why); },
  };
}
