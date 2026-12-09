// SPDX-License-Identifier: Apache-2.0
// Human approval queue for agent requests that policy marks "ask". Pure logic (no DOM); main.js renders `current()`.
//
// Rules, each enforced here and tested:
//  - one prompt at a time, shown with the bridge's sanitised `display` block (rendered as text only);
//  - a decision applies to ONE prompt, identified by a random id, so a stale click can never approve the next request;
//  - no "approve all": there is no API that decides more than the current prompt;
//  - a timeout, a hidden tab, a lock, or a full queue all mean DENY; answers after that do nothing;
//  - a per-agent daily cap stops an agent from wearing the user down with repeated prompts.

const MAX_LINES = 40;
const MAX_LINE_CHARS = 300;
const clip = (v, n) => { const s = typeof v === 'string' ? v : ''; return s.length > n ? `${s.slice(0, n)}...` : s; };

/**
 * @param {{now?:()=>number, setTimer?:Function, clearTimer?:Function, timeoutMs?:number, maxPerAgentPerDay?:number,
 *   maxQueued?:number, isVisible?:()=>boolean, describeAgent?:(agentId:string)=>{label?:string, fingerprint?:string}|null,
 *   onChange?:()=>void, newId?:()=>string}} [o]
 */
export function createApprovals(o = {}) {
  const now = o.now ?? Date.now;
  const setT = o.setTimer ?? ((f, ms) => setTimeout(f, ms));
  const clearT = o.clearTimer ?? ((t) => clearTimeout(t));
  const timeoutMs = o.timeoutMs ?? 30000;
  const dayCap = o.maxPerAgentPerDay ?? 30;
  const maxQueued = o.maxQueued ?? 3;
  const isVisible = o.isVisible ?? (() => true);
  const describe = o.describeAgent ?? (() => null);
  const changed = o.onChange ?? (() => {});
  const newId = o.newId ?? (() => crypto.randomUUID());
  /** @type {Map<string, number[]>} */
  const history = new Map();
  /** @type {{id:string, req:any, shown:object, resolve:(v:any)=>void, timer:any, expiresAt:number}[]} */
  const queue = [];
  let enabled = true;

  const deny = (entry, why) => {
    clearT(entry.timer);
    const i = queue.indexOf(entry);
    if (i >= 0) queue.splice(i, 1);
    entry.resolve({ approved: false, why });
    if (i === 0 && queue[0]) arm(queue[0]);
    changed();
  };
  function arm(entry) { entry.expiresAt = now() + timeoutMs; entry.timer = setT(() => deny(entry, 'timeout'), timeoutMs); }

  function present(req) {
    const d = req.display && typeof req.display === 'object' ? req.display : {};
    const who = describe(String(req.agentId)) ?? {};
    const lines = Array.isArray(d.lines) ? d.lines.slice(0, MAX_LINES).map((l) => clip(l, MAX_LINE_CHARS)) : [];
    return {
      title: clip(d.title, 120) || 'Approve this request?',
      lines,
      requestId: clip(d.requestId, 24),
      agentLabel: clip(who.label, 80),
      fingerprint: clip(who.fingerprint, 80),
    };
  }

  return {
    /** The `approve` hook for createBridge. Resolves to what the bridge requires (it echoes nonce and digest on approval). */
    hook(req) {
      const agentId = String(req?.agentId ?? '');
      if (!enabled) return Promise.resolve(false);
      if (!isVisible()) return Promise.resolve(false); // an interactive prompt nobody can see is a deny
      const t = now();
      const recent = (history.get(agentId) ?? []).filter((x) => t - x < 86400000);
      if (recent.length >= dayCap) { history.set(agentId, recent); return Promise.resolve(false); }
      if (queue.length >= maxQueued + 1) return Promise.resolve(false);
      recent.push(t); history.set(agentId, recent);
      return new Promise((resolve) => {
        const entry = { id: newId(), req, shown: present(req), timer: null, expiresAt: 0,
          resolve: (v) => resolve(v.approved ? { approved: true, nonce: req.nonce, requestDigest: req.requestDigest } : false) };
        queue.push(entry);
        if (queue.length === 1) arm(entry); // the clock for a prompt starts when the user can see it
        changed();
      });
    },

    /** What to show now, or null. `id` must be passed back to decide(). */
    current() {
      const e = queue[0];
      return e ? { id: e.id, ...e.shown, expiresAt: e.expiresAt, queued: queue.length - 1 } : null;
    },

    /** Decides the current prompt only. Returns false (and does nothing) for a stale or unknown id. */
    decide(id, approve) {
      const e = queue[0];
      if (!e || e.id !== id || typeof approve !== 'boolean') return false;
      clearT(e.timer);
      queue.shift();
      e.resolve({ approved: approve, why: approve ? 'approved' : 'refused' });
      if (queue[0]) arm(queue[0]);
      changed();
      return true;
    },

    /** Lock, hidden tab, disconnect: everything pending is denied. */
    cancelAll(why = 'cancelled') { while (queue.length) deny(queue[0], why); },

    /** After this, every request is denied at once (the link is closing). */
    disable() { enabled = false; this.cancelAll('disabled'); },
    get pending() { return queue.length; },
  };
}
