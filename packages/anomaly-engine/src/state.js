// SPDX-License-Identifier: Apache-2.0
import { validateEvent, actorIdOf, StateError, ID_RE } from "./validate.js";

/**
 * @typedef {Object} AnomalyEvent
 * @property {number} ts epoch ms, finite integer, not beyond now + 5 min
 * @property {"edge"|"client"} layer
 * @property {{kind:"human"|"agent", id:string}} actor
 * @property {string} [deviceId] /^[\w.:@-]{1,64}$/
 * @property {string} [tokenId]
 * @property {string} [ip] ignored, NEVER stored
 * @property {string|number} [asn]
 * @property {string} [country]
 * @property {string} op read|write|edit|delete|export|auth (case-insensitive)
 * @property {number} [amount] real number (strings are rejected)
 * @property {string} [category] <= 64 chars, no control chars
 * @property {number} [count] integer 0..1e6
 * @property {number} [bytes]
 * @property {number} [monthsOld]
 * @property {boolean} [untrusted]
 * @property {"ok"|"denied"|"error"} outcome
 */

export const LIMITS = Object.freeze({
  recent: 500,
  recentMaxAgeMs: 24 * 3600 * 1000,
  devices: 50,
  netsPerDevice: 20,
  categories: 100,
  amountsPerCategory: 200,
});

const dict = () => Object.create(null);
export const own = (o, k) => (o && Object.hasOwn(o, k) ? o[k] : undefined);

export function createState(opts = {}) {
  return {
    v: 1,
    tzOffsetMinutes: Number.isFinite(opts.tzOffsetMinutes) ? opts.tzOffsetMinutes : 0,
    hours: new Array(24).fill(0),
    hoursTotal: 0,
    devices: dict(),
    cats: dict(),
    recent: [],
    capped: false,
  };
}

/** Wipe everything learned. Keeps tz offset. */
export function resetState(state) {
  const fresh = createState({ tzOffsetMinutes: state.tzOffsetMinutes });
  for (const k of Object.keys(state)) delete state[k];
  Object.assign(state, fresh);
  return state;
}

export function serializeState(state) {
  return JSON.stringify(state);
}

const bad = (m) => { throw new StateError("invalid anomaly state: " + m); };
const isObj = (o) => o !== null && typeof o === "object" && !Array.isArray(o);
const fin = (n) => typeof n === "number" && Number.isFinite(n);
const str = (s) => typeof s === "string" && s.length <= 64;
const strs = (a, cap) => Array.isArray(a) && a.length <= cap && a.every(str);

/** Strictly validates shape; throws StateError. Returns a clean copy (null-prototype maps). */
export function deserializeState(json) {
  let s;
  try { s = typeof json === "string" ? JSON.parse(json) : structuredClone(json); } catch { bad("unparseable"); }
  if (!isObj(s) || s.v !== 1) bad("version");
  if (!fin(s.tzOffsetMinutes) || Math.abs(s.tzOffsetMinutes) > 1440) bad("tzOffsetMinutes");
  if (!Array.isArray(s.hours) || s.hours.length !== 24 || !s.hours.every((n) => Number.isSafeInteger(n) && n >= 0)) bad("hours");
  if (!Number.isSafeInteger(s.hoursTotal) || s.hoursTotal !== s.hours.reduce((a, b) => a + b, 0)) bad("hoursTotal");
  if (s.capped !== undefined && typeof s.capped !== "boolean") bad("capped");
  if (!isObj(s.devices) || !isObj(s.cats) || !Array.isArray(s.recent)) bad("collections");
  const out = createState({ tzOffsetMinutes: s.tzOffsetMinutes });
  out.hours = s.hours.slice();
  out.hoursTotal = s.hoursTotal;
  out.capped = s.capped === true;
  const dk = Object.keys(s.devices);
  if (dk.length > LIMITS.devices) bad("too many devices");
  for (const id of dk) {
    const d = s.devices[id];
    if (!ID_RE.test(id) || !isObj(d) || !fin(d.first) || !fin(d.last) || !strs(d.asns, LIMITS.netsPerDevice) || !strs(d.countries, LIMITS.netsPerDevice)) bad("device");
    out.devices[id] = { first: d.first, last: d.last, asns: d.asns.slice(), countries: d.countries.slice() };
  }
  const ck = Object.keys(s.cats);
  if (ck.length > LIMITS.categories) bad("too many categories");
  for (const k of ck) {
    const c = s.cats[k];
    if (!str(k) || !Array.isArray(c) || c.length > LIMITS.amountsPerCategory || !c.every(fin)) bad("category");
    out.cats[k] = c.slice();
  }
  if (s.recent.length > LIMITS.recent) bad("recent too long");
  for (const r of s.recent) {
    if (!isObj(r) || !fin(r.ts) || !str(r.scope) || !str(r.op) || !str(r.outcome) || !str(r.kind) || !str(r.layer)) bad("recent entry");
    if (r.actor !== undefined && !str(r.actor)) bad("recent actor");
    if (r.count !== undefined && !fin(r.count)) bad("recent count");
    if (r.untrusted !== undefined && typeof r.untrusted !== "boolean") bad("recent untrusted");
    if (r.invalid !== undefined && typeof r.invalid !== "boolean") bad("recent invalid");
    const c = { ts: r.ts, scope: r.scope, actor: r.actor ?? "", op: r.op, outcome: r.outcome, kind: r.kind, layer: r.layer };
    if (r.count !== undefined) c.count = r.count;
    if (r.untrusted === true) c.untrusted = true;
    if (r.invalid === true) c.invalid = true;
    out.recent.push(c);
  }
  return out;
}

export function hourOf(state, ts) {
  const m = Math.floor(ts / 60000) + state.tzOffsetMinutes;
  return (((Math.floor(m / 60) % 24) + 24) % 24);
}

/** Token scope (fallback actor id). */
export function scopeOf(e) {
  return e.tokenId || e.actor?.id || "";
}

function compact(e) {
  const c = { ts: e.ts, scope: scopeOf(e), actor: e.actor.id, op: e.op, outcome: e.outcome, kind: e.actor.kind, layer: e.layer };
  if (Number.isFinite(e.count)) c.count = e.count;
  if (e.untrusted === true) c.untrusted = true;
  return c;
}

function pushCapped(arr, v, cap) {
  arr.push(v);
  if (arr.length > cap) arr.splice(0, arr.length - cap);
}

/** Add to a bounded list; refuses (and flags state.capped) rather than evicting. */
function addBounded(state, arr, v, cap) {
  if (arr.includes(v)) return;
  if (arr.length >= cap) { state.capped = true; return; }
  arr.push(v);
}

/**
 * Update baselines with one event (mutates and returns state). Never throws on
 * bad events: they are recorded only as a malformed-event marker. Baselines learn
 * ONLY from human actors with outcome "ok"; agent/other events only enter the
 * short window. ip and unknown fields are discarded.
 * Callers should score() BEFORE learn() for the same event.
 * @param {object} [opts] {now}
 */
export function learn(state, raw, opts = {}) {
  const now = Number.isFinite(opts?.now) ? opts.now : Date.now();
  const v = validateEvent(raw, now);
  if (!v.ok) {
    pushCapped(state.recent, { ts: now, scope: "", actor: actorIdOf(raw), op: "invalid", outcome: "invalid", kind: "invalid", layer: "", invalid: true }, LIMITS.recent);
    return state;
  }
  const e = v.event;
  pushCapped(state.recent, compact(e), LIMITS.recent);
  const cutoff = e.ts - LIMITS.recentMaxAgeMs;
  if (state.recent.length && state.recent[0].ts < cutoff) {
    state.recent = state.recent.filter((r) => r.ts >= cutoff);
  }
  if (e.outcome !== "ok" || e.actor.kind !== "human") return state;

  state.hours[hourOf(state, e.ts)]++;
  state.hoursTotal++;

  if (e.deviceId) {
    let d = own(state.devices, e.deviceId);
    if (!d) {
      if (Object.keys(state.devices).length >= LIMITS.devices) state.capped = true;
      else d = state.devices[e.deviceId] = { first: e.ts, last: e.ts, asns: [], countries: [] };
    }
    if (d) {
      d.last = e.ts;
      if (e.asn !== undefined) addBounded(state, d.asns, e.asn, LIMITS.netsPerDevice);
      if (e.country) addBounded(state, d.countries, e.country, LIMITS.netsPerDevice);
    }
  }

  if (e.category && Number.isFinite(e.amount)) {
    let c = own(state.cats, e.category);
    if (!c) {
      if (Object.keys(state.cats).length >= LIMITS.categories) state.capped = true;
      else c = state.cats[e.category] = [];
    }
    if (c) pushCapped(c, e.amount, LIMITS.amountsPerCategory);
  }
  return state;
}
