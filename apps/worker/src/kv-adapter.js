// SPDX-License-Identifier: Apache-2.0
import { byteSize, deviceOps } from './storage.js';

/**
 * Cloudflare Workers KV adapter, written against the documented bindings API
 * (getWithMetadata / put with metadata / delete / list). TESTED ONLY WITH A FAKE.
 *
 * NOT SAFE FOR CONCURRENT WRITERS: KV is eventually consistent and has no compare-and-swap,
 * so the revision check below is read-then-write and NOT atomic across concurrent
 * requests/locations (two PUTs with the same If-Match can both succeed), and revocation
 * reads can be stale. Adapter flag: `concurrencySafe === false`. For production use the
 * D1 adapter (src/d1-adapter.js, atomic conditional UPDATE). Clients should also detect
 * rollback via AAD-bound revisions (threat model #5).
 *
 * @param {any} kv KVNamespace binding
 * @returns {import('./storage.js').Storage}
 */
export function createKvStorage(kv) {
  const decode = (raw, t) => (t === 's' ? new TextDecoder().decode(raw) : new Uint8Array(raw));
  /** @type {import('./storage.js').Storage} */
  const st = {
    concurrencySafe: false,
    async get(key) {
      const r = await kv.getWithMetadata(key, 'arrayBuffer');
      if (!r || r.value === null || r.value === undefined) return null;
      const md = r.metadata || {};
      return { value: decode(r.value, md.t), rev: md.rev ?? 1, size: md.size ?? r.value.byteLength };
    },
    async put(key, value, { expectedRev } = {}) {
      const cur = await kv.getWithMetadata(key, 'arrayBuffer');
      const exists = !!cur && cur.value !== null && cur.value !== undefined;
      const curRev = exists ? (cur.metadata?.rev ?? 1) : null;
      if (expectedRev === null && exists) return { ok: false, rev: curRev };
      if (typeof expectedRev === 'number' && curRev !== expectedRev) return { ok: false, rev: curRev };
      const rev = (curRev ?? 0) + 1;
      await kv.put(key, value, { metadata: { rev, size: byteSize(value), t: typeof value === 'string' ? 's' : 'b' } });
      return { ok: true, rev };
    },
    async delete(key, { expectedRev } = {}) {
      const had = await kv.getWithMetadata(key, 'arrayBuffer');
      if (typeof expectedRev === 'number' && (had?.metadata?.rev ?? 1) !== expectedRev) return false;
      await kv.delete(key);
      return !!had && had.value !== null && had.value !== undefined;
    },
    async list(prefix) {
      const out = [];
      let cursor;
      do {
        const r = await kv.list({ prefix, cursor });
        for (const k of r.keys) out.push({ key: k.name, rev: k.metadata?.rev ?? 1, size: k.metadata?.size ?? 0 });
        cursor = r.list_complete ? undefined : r.cursor;
      } while (cursor);
      return out.sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
    },
  };
  return { ...st, ...deviceOps(st) };
}
