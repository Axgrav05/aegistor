// SPDX-License-Identifier: Apache-2.0
// Inbox state that lives INSIDE the encrypted vault (never on the server in the clear):
//   keys   inbox key pairs (the private half is only ever in the vault). Several may exist so a key created on two devices
//          at once, or rotated later, still opens older proposals. The earliest key is the "active" one handed to agents.
//   seen   proposals already applied ({k: agent key id, id, at}); stops a replaying server from adding an expense twice,
//          even if the user deleted the first copy. Bounded.
//   totals accepted proposal count per agent key id (for the policy's total-write cap). Merged with max().
// Pure functions, no imports from expenses.js (so expenses.js can import this without a cycle).

export const MAX_INBOX_KEYS = 5;
export const MAX_SEEN = 500;
export const MAX_TOTAL_KEYS = 200;
const B64U43 = /^[A-Za-z0-9_-]{43}$/;
const ID_RE = /^[A-Za-z0-9_-]{8,64}$/;
const isObj = (v) => v !== null && typeof v === 'object' && !Array.isArray(v) && Object.getPrototypeOf(v) === Object.prototype;
const exact = (o, keys) => isObj(o) && Object.keys(o).length === keys.length && keys.every((k) => Object.hasOwn(o, k));
const bad = (m) => { throw Object.assign(new Error(m), { code: 'BAD_STATE' }); };

export const emptyInbox = () => ({ keys: [], seen: [], totals: {} });

function checkKey(k) {
  if (!exact(k, ['fp', 'publicJwk', 'privateJwk', 'createdAt'])) bad('inbox key shape');
  if (!B64U43.test(k.fp) || !Number.isSafeInteger(k.createdAt) || k.createdAt < 0) bad('inbox key fields');
  if (!exact(k.publicJwk, ['kty', 'crv', 'x', 'y']) || k.publicJwk.kty !== 'EC' || k.publicJwk.crv !== 'P-256' || !B64U43.test(k.publicJwk.x) || !B64U43.test(k.publicJwk.y)) bad('inbox public key');
  if (!exact(k.privateJwk, ['kty', 'crv', 'x', 'y', 'd']) || k.privateJwk.x !== k.publicJwk.x || k.privateJwk.y !== k.publicJwk.y || !B64U43.test(k.privateJwk.d)) bad('inbox private key');
}

/** Strict decode. undefined (older vaults) becomes an empty inbox. */
export function decodeInbox(v) {
  if (v === undefined) return emptyInbox();
  if (!exact(v, ['keys', 'seen', 'totals'])) bad('inbox shape');
  if (!Array.isArray(v.keys) || v.keys.length > MAX_INBOX_KEYS) bad('inbox keys');
  const fps = new Set();
  for (const k of v.keys) { checkKey(k); if (fps.has(k.fp)) bad('duplicate inbox key'); fps.add(k.fp); }
  if (!Array.isArray(v.seen) || v.seen.length > MAX_SEEN) bad('inbox seen');
  for (const s of v.seen) {
    if (!exact(s, ['k', 'id', 'at']) || !B64U43.test(s.k) || !ID_RE.test(s.id) || !Number.isSafeInteger(s.at) || s.at < 0) bad('inbox seen entry');
  }
  if (!isObj(v.totals) || Object.keys(v.totals).length > MAX_TOTAL_KEYS) bad('inbox totals');
  for (const [k, n] of Object.entries(v.totals)) if (!B64U43.test(k) || !Number.isSafeInteger(n) || n < 0) bad('inbox totals entry');
  return { keys: v.keys.map((k) => ({ ...k, publicJwk: { ...k.publicJwk }, privateJwk: { ...k.privateJwk } })), seen: v.seen.map((s) => ({ ...s })), totals: { ...v.totals } };
}

const byAge = (a, b) => a.createdAt - b.createdAt || (a.fp < b.fp ? -1 : a.fp > b.fp ? 1 : 0);

/** Commutative, associative, idempotent. Keeps the earliest keys, the newest `seen`, the largest totals. */
export function mergeInbox(a = emptyInbox(), b = emptyInbox()) {
  const keys = new Map();
  for (const k of [...a.keys, ...b.keys]) if (!keys.has(k.fp)) keys.set(k.fp, k);
  const seen = new Map();
  for (const s of [...a.seen, ...b.seen]) {
    const key = `${s.k}:${s.id}`;
    const cur = seen.get(key);
    if (!cur || s.at > cur.at) seen.set(key, s);
  }
  const newest = [...seen.values()].sort((x, y) => y.at - x.at || (`${x.k}:${x.id}` < `${y.k}:${y.id}` ? -1 : 1)).slice(0, MAX_SEEN);
  const totals = {};
  for (const [k, n] of [...Object.entries(a.totals), ...Object.entries(b.totals)]) totals[k] = Math.max(totals[k] ?? 0, n);
  const keep = Object.keys(totals).sort().slice(0, MAX_TOTAL_KEYS);
  return {
    keys: [...keys.values()].sort(byAge).slice(0, MAX_INBOX_KEYS),
    seen: newest,
    totals: Object.fromEntries(keep.map((k) => [k, totals[k]])),
  };
}

/** The key agents should seal to: the earliest created (ties by fingerprint), so every device agrees. */
export const activeInboxKey = (inbox) => [...inbox.keys].sort(byAge)[0] ?? null;
