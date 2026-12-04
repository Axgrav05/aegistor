// SPDX-License-Identifier: UNLICENSED
// Plain-DOM glue. NOT covered by automated tests and NOT verified in a real browser. All rendering uses
// textContent / value (never innerHTML). Logic lives in the tested modules.
import { createApp, describeUnlockError } from './app.js';
import { readWorkerOrigin } from './config.js';
import { parsePairFragment, stripFragment, PAIR_MESSAGES, messageFor, formatCountdown } from './pairing.js';
import { STEPUP_MESSAGES, stepUpMessage, stepUpLeft } from './stepup.js';
import { registerServiceWorker, showUpdatePrompt } from './sw-register.js';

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
for (const ev of ['pointerdown', 'keydown']) document.addEventListener(ev, () => app.activity());
document.addEventListener('visibilitychange', () => { if (document.hidden) app.lock('hidden'); });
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
  show(el('h1', { textContent: 'Expenses' }), el('p', { textContent: `Total ${fmt(app.total())}` }), list,
    el('fieldset', {}, el('legend', { textContent: 'Add' }), date, desc, amt, add),
    el('fieldset', {}, el('legend', { textContent: 'Receipt' }), rtext, parse, rbox),
    ...(app.usingWorker ? [add_device, stepUpView()] : []),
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
