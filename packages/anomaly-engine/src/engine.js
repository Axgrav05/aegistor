// SPDX-License-Identifier: Apache-2.0
import { LADDER, validateRules } from "./rules.js";
import { hourOf, scopeOf, own } from "./state.js";
import { validateEvent, validateOptions, actorIdOf } from "./validate.js";

export const DEFAULT_THRESHOLDS = Object.freeze({ warn: 20, stepup: 40, throttle: 60, freeze: 80, lock: 100 });

const asArr = (v) => (Array.isArray(v) ? v : [v]);

function matches(when, e) {
  if (when.op !== undefined && !asArr(when.op).includes(e.op)) return false;
  if (when.outcome !== undefined && !asArr(when.outcome).includes(e.outcome)) return false;
  if (when.actorKind !== undefined && e.actor?.kind !== when.actorKind) return false;
  if (when.untrusted !== undefined && (e.untrusted === true) !== when.untrusted) return false;
  return true;
}

function matchesRecent(when, r) {
  const view = { op: r.op, outcome: r.outcome, actor: { kind: r.kind }, untrusted: r.untrusted };
  return matches(when, view);
}

/** Recent events for one key ("scope" = tokenId, "actor" = actor id) inside the window, up to and including e.ts. */
function windowedBy(state, e, seconds, by) {
  const from = e.ts - seconds * 1000;
  const key = by === "actor" ? e.actor.id : scopeOf(e);
  return state.recent.filter((r) => !r.invalid && (by === "actor" ? r.actor : r.scope) === key && r.ts > from && r.ts <= e.ts);
}
const BYS = ["scope", "actor"];
/** First non-null result across per-token and per-actor windows (rotating tokenId cannot split counts). */
const eitherWindow = (fn) => { for (const by of BYS) { const d = fn(by); if (d) return d; } return null; };

export function median(xs) {
  const a = [...xs].sort((x, y) => x - y);
  const n = a.length;
  if (!n) return NaN;
  return n % 2 ? a[(n - 1) / 2] : (a[n / 2 - 1] + a[n / 2]) / 2;
}

export function robustZ(xs, x) {
  const med = median(xs);
  let mad = median(xs.map((v) => Math.abs(v - med)));
  if (mad === 0) mad = Math.max(0.05 * Math.abs(med), 0.01);
  return (0.6745 * Math.abs(x - med)) / mad;
}

const EVALUATORS = {
  always: () => ({}),
  field_gte(r, e) {
    const v = e[r.when.field];
    return Number.isFinite(v) && v >= r.threshold ? { value: v } : null;
  },
  window_count(r, e, state) {
    return eitherWindow((by) => {
      const n = windowedBy(state, e, r.window.seconds, by).filter((x) => matchesRecent(r.when, x)).length + 1;
      return n >= r.threshold ? { count: n } : null;
    });
  },
  new_device(r, e, state) {
    if (!e.deviceId || Object.keys(state.devices).length === 0) return null;
    return own(state.devices, e.deviceId) ? null : {};
  },
  new_network(r, e, state) {
    const d = own(state.devices, e.deviceId);
    if (!d) return null;
    const newAsn = e.asn !== undefined && d.asns.length > 0 && !d.asns.includes(String(e.asn));
    const newCountry = !!e.country && d.countries.length > 0 && !d.countries.includes(String(e.country));
    return newAsn || newCountry ? { newAsn, newCountry } : null;
  },
  odd_hour(r, e, state) {
    const min = r.params?.minSamples ?? 50;
    if (state.hoursTotal < min) return null;
    const h = hourOf(state, e.ts);
    const frac = state.hours[h] / state.hoursTotal;
    return frac < r.threshold ? { hour: h, fraction: round(frac) } : null;
  },
  amount_outlier(r, e, state) {
    if (!e.category || !Number.isFinite(e.amount)) return null;
    const xs = own(state.cats, e.category);
    if (!xs || xs.length < (r.params?.minSamples ?? 10)) return null;
    const z = robustZ(xs, e.amount);
    return z >= r.threshold ? { robustZ: round(z), amount: e.amount } : null;
  },
  regularity(r, e, state) {
    const need = r.params?.minEvents ?? 8;
    return eitherWindow((by) => {
      const ts = windowedBy(state, e, r.window.seconds, by).map((x) => x.ts);
      ts.push(e.ts);
      if (ts.length < need) return null;
      const last = ts.slice(-need);
      const gaps = [];
      for (let i = 1; i < last.length; i++) gaps.push(last[i] - last[i - 1]);
      const mean = gaps.reduce((a, b) => a + b, 0) / gaps.length;
      if (mean <= 0) return { cv: 0 };
      const sd = Math.sqrt(gaps.reduce((a, g) => a + (g - mean) ** 2, 0) / gaps.length);
      const cv = sd / mean;
      return cv < r.threshold ? { cv: round(cv), events: need } : null;
    });
  },
  after_untrusted(r, e, state) {
    return eitherWindow((by) => {
      const w = windowedBy(state, e, r.window.seconds, by);
      if (!w.some((x) => x.untrusted === true && x.outcome === "ok")) return null;
      const n = w.filter((x) => matchesRecent(r.when, x)).length + 1;
      return n >= r.threshold ? { writes: n } : null;
    });
  },
  malformed_events: () => null, // only meaningful for invalid events; see score()
};

const round = (n) => Math.round(n * 1000) / 1000;

function ladderFor(score, th) {
  let level = "log";
  for (const name of LADDER.slice(1)) if (score >= th[name]) level = name;
  return level;
}

const maxLevel = (a, b) => (LADDER.indexOf(a) >= LADDER.indexOf(b) ? a : b);

function finish(total, floor, th, mode, extra = {}) {
  const scoreVal = round(total);
  const wouldDecide = maxLevel(ladderFor(scoreVal, th), floor);
  return { score: scoreVal, decision: mode === "observe" ? "log" : wouldDecide, wouldDecide, mode, ...extra };
}

/**
 * Pure: does not mutate state or rules. Call learn() afterwards if desired.
 * Throws ConfigError for bad options and Error for bad rules; NEVER throws for a
 * bad event (returns {score:0, hits:[], decision:"log", invalid:true, reason}).
 * @param {{mode?:"observe"|"enforce", thresholds?:object, enabled?:Record<string,boolean>, now?:number}} [opts]
 */
export function score(state, event, rules, opts = {}) {
  const o = validateOptions(opts, DEFAULT_THRESHOLDS);
  const { mode, thresholds: th, enabled, now } = o;
  const errs = validateRules(rules);
  if (errs.length) throw new Error("invalid rules: " + errs.join("; "));

  const v = validateEvent(event, now);
  const hits = [];
  let total = 0;
  let floor = "log";
  const on = (r) => r.enabled !== false && !(enabled && enabled[r.id] === false);
  if (!v.ok) {
    const actor = actorIdOf(event);
    for (const r of rules) {
      if (!on(r) || r.when.test !== "malformed_events") continue;
      const from = now - r.window.seconds * 1000;
      const n = state.recent.filter((x) => x.invalid && x.actor === actor && x.ts > from).length + 1;
      if (n < r.threshold) continue;
      hits.push({ ruleId: r.id, weight: r.weight, action: r.action, detail: { count: n } });
      total += r.weight;
      floor = maxLevel(floor, r.action);
    }
    return { ...finish(total, floor, th, mode, { hits: undefined }), hits, invalid: true, reason: v.reason };
  }
  const e = v.event;
  for (const r of rules) {
    if (!on(r)) continue;
    if (r.layer !== "any" && r.layer !== e.layer) continue;
    if (!matches(r.when, e)) continue;
    const detail = EVALUATORS[r.when.test](r, e, state);
    if (!detail) continue;
    hits.push({ ruleId: r.id, weight: r.weight, action: r.action, detail });
    total += r.weight;
    floor = maxLevel(floor, r.action);
  }
  return { ...finish(total, floor, th, mode), hits };
}
