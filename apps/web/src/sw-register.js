// SPDX-License-Identifier: UNLICENSED
// Service worker registration + update-available prompt. Plain DOM, textContent only, no inline script.
// Not verified in a real browser; logic is tested with mocks.

/** Shows a dismissible "update available" bar. Returns the element. */
export function showUpdatePrompt(doc, onAccept) {
  const bar = doc.createElement('div');
  bar.setAttribute('role', 'status');
  bar.id = 'update-prompt';
  const msg = doc.createElement('span');
  msg.textContent = 'A new version of Aegistor is available. ';
  const yes = doc.createElement('button');
  yes.textContent = 'Reload to update';
  yes.addEventListener('click', () => { yes.disabled = true; onAccept(); });
  const no = doc.createElement('button');
  no.textContent = 'Later';
  no.addEventListener('click', () => bar.remove());
  bar.append(msg, yes, no);
  doc.body.append(bar);
  return bar;
}

/**
 * @param {{navigator:any, onUpdate?:(accept:()=>void)=>void, reload?:()=>void, swUrl?:string}} o
 * @returns {Promise<any|null>} the registration, or null when unsupported / registration failed
 */
export async function registerServiceWorker({ navigator, onUpdate = () => {}, reload = () => {}, swUrl = '/sw.js' }) {
  const sw = navigator?.serviceWorker;
  if (!sw) return null;
  let reg;
  try { reg = await sw.register(swUrl, { scope: '/' }); } catch { return null; }
  const accept = (worker) => () => worker.postMessage({ type: 'SKIP_WAITING' });
  // Only treat a waiting worker as an update when an older one already controls the page.
  const offer = (worker) => { if (sw.controller) onUpdate(accept(worker)); };
  if (reg.waiting) offer(reg.waiting);
  reg.addEventListener('updatefound', () => {
    const w = reg.installing;
    if (!w) return;
    w.addEventListener('statechange', () => { if (w.state === 'installed') offer(w); });
  });
  let reloaded = false;
  sw.addEventListener('controllerchange', () => { if (sw.controller && !reloaded) { reloaded = true; reload(); } });
  return reg;
}
