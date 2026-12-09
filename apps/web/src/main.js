// SPDX-License-Identifier: Apache-2.0
// Plain-DOM glue. NOT covered by automated tests and NOT verified in a real browser. All rendering uses
// textContent / value (never innerHTML). Logic lives in the tested modules.
import { createApp, describeUnlockError, FIRST_SYNC_MESSAGE } from './app.js';
import { readWorkerOrigin } from './config.js';
import { parsePairFragment, stripFragment, PAIR_MESSAGES, messageFor, formatCountdown } from './pairing.js';
import { STEPUP_MESSAGES, stepUpMessage, stepUpLeft, StepUpError } from './stepup.js';
import { AGENT_TEMPLATES, GRANTABLE_SCOPES, AgentError } from './agents.js';
import { registerServiceWorker, showUpdatePrompt } from './sw-register.js';
import { createApprovals } from './approvals.js';
import { createLinkHost } from './link.js';
import { generatePairingSecret } from '../../../packages/bridge-link/src/session.js';

// Pairing fragment: read it and strip it from the address bar/history IMMEDIATELY (before any await or render).
const pairFrag = parsePairFragment(location.hash);
if (pairFrag.present) stripFragment(location, history);

const root = document.getElementById('app');
const statusEl = document.getElementById('status');
const setStatus = (text, kind = 'info') => { statusEl.textContent = text; statusEl.className = kind === 'error' ? 'error' : 'status'; };
const labeled = (text, input) => el('label', {}, text, input);
const el = (tag, props = {}, ...kids) => {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) { if (k === 'onclick') n.addEventListener('click', v); else n[k] = v; }
  n.append(...kids);
  return n;
};
const fmt = (c) => (c < 0 ? '-' : '') + '$' + (Math.abs(c) / 100).toFixed(2);
const toCents = (s) => { const m = /^(-?)(\d+)(?:\.(\d{1,2}))?$/.exec(s.trim()); return m ? (m[1] ? -1 : 1) * (Number(m[2]) * 100 + Number((m[3] ?? '').padEnd(2, '0') || 0)) : NaN; };

const app = createApp({
  storage: window.localStorage,
  credentials: navigator.credentials,
  fetchFn: (...a) => window.fetch(...a),
  workerOrigin: readWorkerOrigin(document),
  appOrigin: location.origin,
  rpId: location.hostname,
  onLocked: (info) => render(`Locked (${info.reason})${info.unsyncedChanges ? '; unsynced changes were discarded' : ''}.`),
});
// Agent approvals: a prompt nobody can see is a deny, and locking or hiding the tab denies everything pending.
const approvalBox = el('div', { id: 'approval' });
approvalBox.hidden = true;
document.body.append(approvalBox);
const agentInfo = (id) => { try { const a = app.agents().find((x) => x.agentId === id); return a ? { label: a.label, fingerprint: a.keyid.slice(0, 16) } : null; } catch { return null; } };
const approvals = createApprovals({ isVisible: () => !document.hidden, describeAgent: agentInfo, onChange: () => renderApproval() });
function renderApproval() {
  const cur = approvals.current();
  if (!cur) { approvalBox.hidden = true; approvalBox.replaceChildren(); return; }
  const deny = el('button', { textContent: 'Deny', onclick: () => approvals.decide(cur.id, false) });
  const approve = el('button', { textContent: 'Approve this one request', onclick: () => approvals.decide(cur.id, true) });
  approvalBox.replaceChildren(
    el('h2', { id: 'approval-title', textContent: cur.title }),
    el('p', { textContent: `Agent "${cur.agentLabel || 'unknown'}", key ${cur.fingerprint || 'unknown'}. Request ${cur.requestId}.` }),
    el('pre', { textContent: cur.lines.join('\n') }),
    el('p', { textContent: cur.queued ? `${cur.queued} more waiting. Each needs its own answer.` : 'No answer in 30 seconds means Deny.' }),
    deny, approve);
  approvalBox.setAttribute('role', 'alertdialog');
  approvalBox.setAttribute('aria-modal', 'true');
  approvalBox.setAttribute('aria-labelledby', 'approval-title');
  approvalBox.hidden = false;
  deny.focus(); // the safe answer is the default; there is no Enter-to-approve
}
const linkHost = createLinkHost({ app, approvals, onStatus: (s, why) => { setStatus(s === 'connected' ? 'Agent link connected.' : s === 'closed' ? `Agent link closed${why ? ` (${why})` : ''}.` : 'Connecting to the agent proxy...'); } });

for (const ev of ['pointerdown', 'keydown']) document.addEventListener(ev, () => app.activity());
document.addEventListener('visibilitychange', () => { if (document.hidden) { approvals.cancelAll('hidden'); app.lock('hidden'); } });
window.addEventListener('pagehide', () => app.lock('pagehide'));

const show = (...nodes) => root.replaceChildren(...nodes);
const msg = (e) => el('p', { className: 'error', textContent: `Error: ${describeUnlockError(e)}` });
const err = (e) => el('p', { className: 'error', textContent: `${e?.name ?? 'Error'}: ${e?.code ?? ''} ${e?.message ?? ''}` });

async function render(note) {
  if (app.status === 'no-vault') return onboardingView(note);
  if (app.status === 'locked') return unlockView(note);
  return mainView(note);
}

/** Drops key material AND the in-memory API token (this device must be paired again or given a token). */
function forgetButton() {
  return el('button', { textContent: 'Sign out / forget this device', onclick: () => { app.forget(); setStatus('Signed out. This device no longer holds access to your server; use a new pairing link or token to reconnect.'); render(); } });
}

function onboardingView(note) {
  const pass = el('input', { type: 'password', placeholder: 'optional passphrase (12+ chars)', autocomplete: 'new-password' });
  const pk = el('input', { type: 'checkbox' });
  const token = el('input', { type: 'password', placeholder: 'worker token (memory only)', autocomplete: 'off', id: 'token-ob' });
  const out = el('div');
  const go = async () => {
    try {
      if (token.value) app.setToken(token.value); // empty keeps a token obtained by pairing
      token.value = ''; // the app keeps it in memory only
      const ob = await app.beginOnboarding({ passphrase: pass.value || undefined, passkey: pk.checked });
      const typed = el('input', { placeholder: 'retype recovery key', autocomplete: 'off' });
      const key = el('pre', { textContent: ob.recoveryKey.take() }); // shown once
      const status = el('p', { textContent: `Passkey: ${ob.passkey.enrolled ? 'enrolled' : ob.passkey.reason}` });
      show(el('h1', { textContent: 'Save your recovery key' }), key, status, typed,
        el('button', { textContent: 'I saved it', onclick: async () => { try { key.textContent = ''; await ob.confirm(typed.value); render(); } catch (e) { status.replaceWith(msg(e)); } } }));
    } catch (e) { out.replaceChildren(msg(e)); }
  };
  show(el('h1', { textContent: 'Set up Aegistor' }), note ? el('p', { textContent: note }) : '', ...(app.usingWorker && !app.hasToken ? [labeled('Worker token (only if you have no pairing link)', token)] : []), pass,
    el('label', {}, pk, ' also enroll a passkey'), el('button', { textContent: 'Create vault', onclick: go }), out);
}

function unlockView(note) {
  const rk = el('input', { placeholder: 'recovery key', autocomplete: 'off' });
  const pw = el('input', { type: 'password', placeholder: 'passphrase', autocomplete: 'current-password' });
  const token = el('input', { type: 'password', placeholder: 'worker token (memory only)', autocomplete: 'off', id: 'token-un' });
  const out = el('div');
  const go = async (usePasskey) => {
    try {
      if (token.value) app.setToken(token.value); // empty keeps a token obtained by pairing
      await app.unlock({ usePasskey, recoveryKey: rk.value || undefined, passphrase: pw.value || undefined });
      rk.value = pw.value = token.value = '';
      render();
    } catch (e) { out.replaceChildren(msg(e)); }
  };
  show(el('h1', { textContent: 'Unlock' }), note ? el('p', { textContent: note }) : '',
    ...(app.usingWorker && !app.hasToken ? [labeled('Worker token (only if you have no pairing link)', token)] : []), rk, pw,
    ...(app.methods.passkey ? [el('button', { textContent: 'Unlock with passkey', onclick: () => go(true) })] : []),
    el('button', { textContent: 'Unlock', onclick: () => go(false) }),
    ...(app.usingWorker && app.hasToken ? [forgetButton()] : []), out);
}

/** "Add a device": creates a one-time pairing link (admin token needed). The link carries no key material. */
function addDeviceView() {
  const scope = el('select', { id: 'pair-scope' }, el('option', { value: 'rw', textContent: 'Read and write' }), el('option', { value: 'ro', textContent: 'Read only' }));
  const ttl = el('select', { id: 'pair-ttl' }, ...[[600, '10 minutes'], [1800, '30 minutes'], [3600, '60 minutes']].map(([v, t]) => el('option', { value: String(v), textContent: t })));
  const out = el('div');
  out.setAttribute('role', 'status');
  out.setAttribute('aria-live', 'polite');
  let timer = null;
  const stop = () => { if (timer !== null) { clearInterval(timer); timer = null; } };
  const make = el('button', { textContent: 'Create pairing link', onclick: async () => {
    stop();
    out.replaceChildren(el('p', { textContent: 'Creating link...' }));
    try {
      const r = await app.createPairLink({ scope: scope.value, ttlSeconds: Number(ttl.value) });
      const linkBox = el('input', { id: 'pair-link', type: 'text', readOnly: true, value: r.link, autocomplete: 'off' });
      const left = el('p', { textContent: '' });
      const tick = () => {
        if (!left.isConnected) return stop();
        const t = formatCountdown(r.expires, Date.now());
        left.textContent = t === 'Expired' ? 'This link has expired. Create a new one.' : `Expires in ${t}. It works once.`;
        if (t === 'Expired') { stop(); linkBox.value = ''; copy.disabled = true; setStatus('The pairing link expired.'); }
      };
      const copy = el('button', { textContent: 'Copy link', onclick: async () => {
        try { await navigator.clipboard.writeText(linkBox.value); setStatus('Link copied.'); } catch { linkBox.select(); setStatus('Select the link and copy it manually.'); }
      } });
      out.replaceChildren(labeled('Pairing link', linkBox), copy, left,
        el('p', { textContent: 'Share it privately. Anyone with the link can pair one device until it expires. It does not unlock your data: the new device still needs your recovery key, passphrase or passkey.' }));
      tick();
      timer = setInterval(tick, 1000);
    } catch (e) { out.replaceChildren(el('p', { className: 'error', textContent: `Error: ${e?.code && PAIR_MESSAGES[e.code] ? messageFor(e) : 'Could not create a pairing link.'}` })); }
  } });
  return el('fieldset', {}, el('legend', { textContent: 'Add a device' }), labeled('Access', scope), labeled('Link valid for', ttl), make, out);
}

/** Step-up: confirm sensitive actions with a passkey (human only). Tokens live in memory; nothing here is persisted but ids. */
function stepUpView() {
  const out = el('p', { id: 'stepup-status', textContent: app.stepUpEnabled ? STEPUP_MESSAGES.idle : STEPUP_MESSAGES.NOT_ENROLLED });
  out.setAttribute('role', 'status');
  out.setAttribute('aria-live', 'polite');
  const action = el('select', { id: 'stepup-action' }, ...[['delete', 'Delete data'], ['export', 'Export data'], ['key_change', 'Change keys or passkeys'], ['agent_permission', 'Change agent permissions']].map(([v, t]) => el('option', { value: v, textContent: t })));
  const confirm = el('button', { id: 'stepup-confirm', textContent: 'Confirm with passkey', disabled: !app.stepUpEnabled, onclick: async () => {
    confirm.disabled = true; confirm.setAttribute('aria-busy', 'true');
    out.textContent = STEPUP_MESSAGES.confirming;
    try {
      const r = await app.stepUp(action.value, { fresh: true });
      out.textContent = `${STEPUP_MESSAGES.confirmed} (${Math.floor(stepUpLeft(r.expires, Date.now()) / 60)} min left)`;
    } catch (e) { out.textContent = stepUpMessage(e); } finally { confirm.disabled = false; confirm.removeAttribute('aria-busy'); }
  } });
  const enable = el('button', { id: 'stepup-enable', textContent: 'Enable step-up passkey', onclick: async () => {
    enable.disabled = true;
    out.textContent = STEPUP_MESSAGES.confirming;
    try { await app.enableStepUp(); out.textContent = STEPUP_MESSAGES.enabled; confirm.disabled = false; enable.hidden = true; } catch (e) { out.textContent = stepUpMessage(e); enable.disabled = false; }
  } });
  enable.hidden = app.stepUpEnabled;
  return el('fieldset', {}, el('legend', { textContent: 'Sensitive actions' }), labeled('Action', action), confirm, enable, out);
}

/**
 * Connect an agent (locked decision 2). One row per agent with a one-click Revoke. Granting access needs a fresh
 * passkey confirmation (human only); revoking only tightens access, so it does not. Delete is never offered.
 */
function agentsView() {
  const out = el('p', { id: 'agents-status', textContent: app.stepUpEnabled ? '' : app.usingWorker ? 'Connecting an agent needs a step-up passkey. Enable it under "Sensitive actions" first.' : 'Connecting an agent needs a server connection and a step-up passkey, so it is unavailable in this local-only copy.' });
  out.setAttribute('role', 'status');
  out.setAttribute('aria-live', 'polite');
  const list = el('ul', { id: 'agents-list' });
  const keysBox = el('textarea', { id: 'agents-keys', rows: 5, readOnly: true });
  const redraw = () => {
    list.replaceChildren();
    const agents = app.agents();
    if (agents.length === 0) list.append(el('li', { textContent: 'No agents connected.' }));
    for (const a of agents) {
      const title = AGENT_TEMPLATES.find((x) => x.id === a.template)?.title ?? a.template;
      const row = el('li', { textContent: `${a.label} (key ${a.keyid.slice(0, 8)}): ${title}, ${a.status}, ${a.status === 'revoked' ? 'revoked' : 'expires'} ${(a.status === 'revoked' ? new Date(a.revokedAt) : new Date(a.policy.expiresAt)).toLocaleString()} ` });
      if (a.status !== 'revoked') {
        row.append(el('button', { textContent: 'Revoke', onclick: async () => {
          try { await app.revokeAgent(a.agentId); out.textContent = `${a.label} was revoked. It is blocked on this device now.`; redraw(); } catch (e) { out.textContent = agentMessage(e); }
        } }));
      }
      list.append(row);
    }
    const keys = app.agentKeys();
    keysBox.value = Object.keys(keys).length ? JSON.stringify(keys, null, 2) : '';
  };

  const name = el('input', { id: 'agent-name', maxLength: 120, autocomplete: 'off' });
  const key = el('textarea', { id: 'agent-key', rows: 3, placeholder: '{"kty":"OKP","crv":"Ed25519","x":"..."}', autocomplete: 'off', spellcheck: false });
  const tmpl = el('select', { id: 'agent-template' }, ...AGENT_TEMPLATES.map((x) => el('option', { value: x.id, textContent: x.title })));
  const tmplInfo = el('p', { id: 'agent-template-info' });
  const scopeBoxes = GRANTABLE_SCOPES.map((s) => el('input', { type: 'checkbox', value: s, id: `scope-${s}` }));
  const custom = el('fieldset', { hidden: true }, el('legend', { textContent: 'Scopes (delete is never available)' }),
    ...scopeBoxes.map((b) => el('label', {}, b, ` ${b.value}`)));
  const syncInfo = () => { tmplInfo.textContent = AGENT_TEMPLATES.find((x) => x.id === tmpl.value).description; custom.hidden = tmpl.value !== 'custom'; };
  tmpl.addEventListener('change', syncInfo);
  syncInfo();
  const pad = (n) => String(n).padStart(2, '0');
  const local = (d) => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
  const expiry = el('input', { id: 'agent-expiry', type: 'datetime-local', value: local(new Date(Date.now() + 30 * 86400000)) });
  const origin = el('input', { id: 'agent-origin', placeholder: 'https://agent.example (only if it calls your server directly)', autocomplete: 'off' });

  const connect = el('button', { id: 'agent-connect', textContent: 'Connect agent (confirm with passkey)', disabled: !app.stepUpEnabled, onclick: async () => {
    connect.disabled = true; connect.setAttribute('aria-busy', 'true');
    out.textContent = STEPUP_MESSAGES.confirming;
    try {
      const when = new Date(expiry.value);
      const r = await app.connectAgent({
        label: name.value, publicKey: key.value, template: tmpl.value, signatureAgent: origin.value,
        expiresAt: Number.isNaN(when.getTime()) ? '' : when.toISOString(),
        ...(tmpl.value === 'custom' ? { scopes: scopeBoxes.filter((b) => b.checked).map((b) => b.value) } : {}),
      });
      name.value = ''; key.value = ''; origin.value = '';
      out.textContent = `${r.agent.label} is connected. It can do only what "${AGENT_TEMPLATES.find((x) => x.id === r.agent.template).title}" allows, until it expires.`;
      redraw();
    } catch (e) { out.textContent = agentMessage(e); } finally { connect.disabled = !app.stepUpEnabled; connect.removeAttribute('aria-busy'); }
  } });

  redraw();
  return el('fieldset', {}, el('legend', { textContent: 'Connect an agent' }),
    list, labeled('Name', name), labeled('Agent public key (Ed25519 JWK)', key), labeled('Permission level', tmpl), tmplInfo, custom,
    labeled('Expires (required, at most a year)', expiry), labeled('Agent address (optional)', origin), connect, out,
    el('p', { textContent: 'Revoking blocks an agent on this device immediately. An agent that calls your server directly stays allowed until you set the key list below as your server\'s AGENT_KEYS secret and redeploy. Paste only PUBLIC keys; never a private key.' }),
    labeled('Server key list (AGENT_KEYS)', keysBox));
}
function linkView() {
  const agentSel = el('select', { id: 'link-agent' });
  for (const a of app.agents().filter((x) => x.status === 'active')) agentSel.append(el('option', { value: a.agentId, textContent: `${a.label} (key ${a.keyid.slice(0, 8)})` }));
  const port = el('input', { id: 'link-port', placeholder: 'proxy port, e.g. 47615', inputMode: 'numeric' });
  const codeBox = el('pre', { id: 'link-code', textContent: '' });
  const out = el('p', { id: 'link-status', textContent: '' });
  out.setAttribute('role', 'status');
  let code = null;
  const make = el('button', { textContent: 'New pairing code', onclick: () => { code = generatePairingSecret().code; codeBox.textContent = code; out.textContent = `Start the proxy with AEGISTOR_PAIR_CODE set to this code and AEGISTOR_APP_ORIGIN=${location.origin}, then enter the port it prints.`; } });
  const connect = el('button', { textContent: 'Connect', onclick: async () => {
    if (!code) { out.textContent = 'Create a pairing code first.'; return; }
    connect.disabled = true;
    try {
      await linkHost.connect({ port: Number(port.value), code, agentId: agentSel.value });
      out.textContent = 'Connected. Locking the app or hiding this tab disconnects the agent.';
    } catch (e) { out.textContent = e?.code === 'CONNECT_FAILED' ? 'Could not connect. Check the port and the pairing code, and that this page was started with the agent link enabled.' : agentMessage(e) === 'Could not complete that. Nothing was changed.' ? (e?.message ?? 'Could not connect.') : agentMessage(e); }
    finally { code = null; codeBox.textContent = ''; connect.disabled = false; }
  } });
  const disconnect = el('button', { textContent: 'Disconnect', onclick: () => { linkHost.disconnect('disconnected by you'); out.textContent = 'Disconnected.'; } });
  return el('fieldset', {}, el('legend', { textContent: 'Agent link (this tab answers the agent)' }),
    el('p', { textContent: 'The agent talks to a small local program, which talks to this tab. Your data never leaves this tab except as the answers you allow. Only one link at a time.' }),
    labeled('Agent', agentSel), make, codeBox, labeled('Proxy port', port), connect, disconnect, out);
}
const agentMessage = (e) => (e instanceof StepUpError ? stepUpMessage(e) : e instanceof AgentError ? e.message : e?.code === 'FIRST_SYNC_UNVERIFIED' ? FIRST_SYNC_MESSAGE : e?.code === 'LOCKED' ? 'The app is locked.' : 'Could not complete that. Nothing was changed.');

function mainView(note) {
  const list = el('ul');
  for (const e of app.list()) list.append(el('li', { textContent: `${e.date} ${e.description} ${fmt(e.amountCents)}${e.receipt ? ' (receipt)' : ''}` }));
  const date = el('input', { type: 'date' });
  const desc = el('input', { placeholder: 'description' });
  const amt = el('input', { placeholder: '12.34', inputMode: 'decimal' });
  const out = el('p', { textContent: note ?? '' });
  const add = el('button', { textContent: 'Add expense', onclick: async () => {
    try { const r = await app.add({ date: date.value, description: desc.value, amountCents: toCents(amt.value), category: 'other' }); out.textContent = `Saved (${r.sync.status}).`; render(out.textContent); } catch (e) { out.replaceChildren(err(e)); }
  } });

  // Receipt: parse proposes, the user must type the total themselves (nothing is prefilled or auto-saved).
  const rtext = el('textarea', { rows: 6, placeholder: 'paste receipt text' });
  const rbox = el('div');
  const parse = el('button', { textContent: 'Parse receipt', onclick: () => {
    try {
      const d = app.parseReceipt(rtext.value);
      const p = d.proposal;
      const total = el('input', { placeholder: 'type the total you confirm, e.g. 12.34' });
      const store = el('input', { placeholder: 'store' });
      const rdate = el('input', { type: 'date' });
      const info = el('p', { textContent: p ? `Parser suggests ${fmt(p.totalCents)} (${p.confidence}) from: ${p.evidenceLine}` : `Parser could not find a total (${d.abstain.reason}). Enter it manually.` });
      rbox.replaceChildren(info, store, rdate, total, el('button', { textContent: 'Confirm total and save', onclick: async () => {
        try {
          const c = d.confirm({ confirmedTotalCents: toCents(total.value), userConfirmed: true, store: store.value, date: rdate.value, id: crypto.randomUUID(), fileRef: 'unattached:' + crypto.randomUUID() });
          await app.saveConfirmedReceipt(c);
          render('Receipt saved.');
        } catch (e) { rbox.append(err(e)); }
      } }));
    } catch (e) { rbox.replaceChildren(err(e)); }
  } });

  const add_device = addDeviceView();
  const firstSync = app.firstSyncPending
    ? [el('fieldset', { id: 'first-sync' }, el('legend', { textContent: 'Check this copy first' }), el('p', { className: 'error', textContent: FIRST_SYNC_MESSAGE }),
      el('button', { id: 'first-sync-accept', textContent: 'I checked: this copy is current', onclick: async () => { try { await app.acceptFirstSync(); render('Thanks. Agent changes are enabled on this device.'); } catch (e) { out.replaceChildren(err(e)); } } }))]
    : [];
  show(...firstSync, el('h1', { textContent: 'Expenses' }), el('p', { textContent: `Total ${fmt(app.total())}` }), list,
    el('fieldset', {}, el('legend', { textContent: 'Add' }), date, desc, amt, add),
    el('fieldset', {}, el('legend', { textContent: 'Receipt' }), rtext, parse, rbox),
    ...(app.usingWorker ? [add_device, stepUpView()] : []),
    agentsView(),
    linkView(),
    out, el('button', { textContent: 'Sync', onclick: async () => { try { await app.sync(); render('Synced.'); } catch (e) { out.replaceChildren(err(e)); } } }),
    el('button', { textContent: 'Lock', onclick: () => app.lock() }),
    ...(app.usingWorker ? [forgetButton()] : []));
}

async function start() {
  await app.init();
  if (!pairFrag.present) return render();
  // Pairing: redeem automatically, then continue to the normal unlock/onboarding screen.
  setStatus(PAIR_MESSAGES.pairing);
  try {
    if (pairFrag.code === null) throw Object.assign(new Error('bad link'), { code: 'INVALID_LINK' });
    await app.redeemPairing(pairFrag.code);
    setStatus(PAIR_MESSAGES.paired);
  } catch (e) {
    setStatus(messageFor(e), 'error');
  }
  return render();
}
start().catch((e) => show(err(e)));

registerServiceWorker({ navigator, reload: () => location.reload(), onUpdate: (accept) => showUpdatePrompt(document, accept) });
