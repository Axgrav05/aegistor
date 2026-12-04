// SPDX-License-Identifier: Apache-2.0
// Sealed inbox routes. The server stores opaque ciphertext only; it cannot read or forge proposals.
//  POST   /v1/inbox       a DECLARED (signed) agent appends one sealed proposal. Quotas per agent and in total.
//  GET    /v1/inbox       the signed-in human lists pending items.
//  DELETE /v1/inbox/:id   the signed-in human removes an item after ingesting it.
// Attribution is NOT trusted from the server: the owner's app verifies the agent's inner signature (packages/inbox).
import { HttpError, json, readBodyLimited } from './http.js';
import { looksSealed, MAX_SEALED_BYTES } from '../../../packages/inbox/src/index.js';

const num = (v, d) => (Number.isInteger(Number(v)) && Number(v) > 0 ? Number(v) : d);
const DEC = new TextDecoder('utf-8', { fatal: true });
const ITEM_ID_RE = /^[0-9a-f]{16}-\d{13}-[0-9a-f]{8}$/;
const hex = (u8) => [...u8].map((b) => b.toString(16).padStart(2, '0')).join('');

/** POST /v1/inbox */
export async function postInbox(c) {
  if (c.actorKind !== 'declared' || !c.actorId) throw new HttpError(403, 'agent_required', 'A signed agent request is required');
  const body = await readBodyLimited(c.request, MAX_SEALED_BYTES + 512);
  c.addBytes(body.byteLength);
  let text;
  try { text = DEC.decode(body); } catch { throw new HttpError(422, 'invalid_sealed', 'Invalid sealed proposal'); }
  if (!looksSealed(text)) throw new HttpError(422, 'invalid_sealed', 'Invalid sealed proposal');

  const agentKey = c.actorId.slice('agent:'.length);
  if (!/^[0-9a-f]{16}$/.test(agentKey)) throw new HttpError(403, 'agent_required', 'A signed agent request is required');
  const perAgent = (await c.storage.list(`inbox/${agentKey}-`)).length;
  if (perAgent >= num(c.env.MAX_INBOX_PER_AGENT, 50)) throw new HttpError(429, 'inbox_full', 'Inbox limit reached for this agent');
  const all = await c.storage.list('inbox/');
  if (all.length >= num(c.env.MAX_INBOX_TOTAL, 500)) throw new HttpError(429, 'inbox_full', 'Inbox is full');

  const rnd = hex(crypto.getRandomValues(new Uint8Array(4)));
  const id = `${agentKey}-${String(c.now()).padStart(13, '0')}-${rnd}`;
  const record = JSON.stringify({ at: c.now(), sealed: text });
  const r = await c.storage.put(`inbox/${id}`, record, { expectedRev: null });
  if (!r.ok) throw new HttpError(409, 'conflict', 'Try again');
  return json({ id }, 201);
}

/** GET /v1/inbox (human): bounded list. */
export async function listInbox(c) {
  if (!c.human) throw new HttpError(403, 'human_required', 'A signed-in human session is required');
  const items = (await c.storage.list('inbox/')).slice(0, num(c.env.MAX_INBOX_LIST, 100));
  const out = [];
  for (const it of items) {
    const e = await c.storage.get(it.key);
    if (!e) continue;
    let rec;
    try { rec = JSON.parse(/** @type {string} */ (e.value)); } catch { continue; }
    if (typeof rec.sealed !== 'string') continue;
    c.addBytes(e.size);
    out.push({ id: it.key.slice('inbox/'.length), at: rec.at, sealed: rec.sealed });
  }
  return json({ items: out });
}

/** DELETE /v1/inbox/:id (human) */
export async function deleteInbox(c) {
  if (!c.human) throw new HttpError(403, 'human_required', 'A signed-in human session is required');
  if (!ITEM_ID_RE.test(c.id)) throw new HttpError(400, 'invalid_id', 'Invalid id');
  const ok = await c.storage.delete(`inbox/${c.id}`);
  if (!ok) throw new HttpError(404, 'not_found', 'Not found');
  return new Response(null, { status: 204 });
}
