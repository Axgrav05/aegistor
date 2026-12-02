// SPDX-License-Identifier: Apache-2.0
// Strict event/option validation. Pure; never reads a clock (callers pass `now`).

export class ConfigError extends Error {
  constructor(msg) { super(msg); this.name = "ConfigError"; this.code = "ANOMALY_CONFIG"; }
}
export class StateError extends Error {
  constructor(msg) { super(msg); this.name = "StateError"; this.code = "ANOMALY_STATE"; }
}

import { OPERATIONS } from "./operations.js";
export const OPS = OPERATIONS;
export const MAX_FUTURE_SKEW_MS = 5 * 60 * 1000;
export const ID_RE = /^[\w.:@-]{1,64}$/;
const LABEL_RE = /^[^\p{Cc}\p{Cf}\p{Zl}\p{Zp}]{1,64}$/u;
const OUTCOMES = ["ok", "denied", "error"];
const LAYERS = ["edge", "client"];
const KINDS = ["human", "agent"];
const MAX_TS = 8.64e15;

const isId = (v) => typeof v === "string" && v.length <= 64 && ID_RE.test(v);
const isNum = (v, lo, hi) => typeof v === "number" && Number.isFinite(v) && v >= lo && v <= hi;
const isInt = (v, lo, hi) => isNum(v, lo, hi) && Number.isInteger(v);
const present = (v) => v !== undefined && v !== null;

/** Actor id usable for bookkeeping of malformed events, else "?". */
export function actorIdOf(e) {
  const id = e && typeof e === "object" ? e.actor?.id : undefined;
  return isId(id) ? id : "?";
}

/**
 * @returns {{ok:true, event:object}|{ok:false, reason:string}}  Never throws.
 */
export function validateEvent(e, now = Date.now()) {
  try {
    if (!e || typeof e !== "object" || Array.isArray(e)) return { ok: false, reason: "event must be an object" };
    const nowOk = Number.isFinite(now) ? now : Date.now();
    if (!isInt(e.ts, 0, MAX_TS)) return { ok: false, reason: "ts must be a finite non-negative integer" };
    if (e.ts > nowOk + MAX_FUTURE_SKEW_MS) return { ok: false, reason: "ts is in the future" };
    if (!LAYERS.includes(e.layer)) return { ok: false, reason: "layer must be edge|client" };
    const a = e.actor;
    if (!a || typeof a !== "object" || !KINDS.includes(a.kind) || !isId(a.id)) return { ok: false, reason: "invalid actor" };
    if (typeof e.op !== "string" || e.op.length > 16) return { ok: false, reason: "invalid op" };
    const op = e.op.toLowerCase();
    if (!OPS.includes(op)) return { ok: false, reason: "op not in allowlist" };
    if (!OUTCOMES.includes(e.outcome)) return { ok: false, reason: "invalid outcome" };
    const out = { ts: e.ts, layer: e.layer, actor: { kind: a.kind, id: a.id }, op, outcome: e.outcome };
    for (const f of ["deviceId", "tokenId", "country"]) {
      if (!present(e[f])) continue;
      if (!isId(e[f])) return { ok: false, reason: `invalid ${f}` };
      out[f] = e[f];
    }
    if (present(e.asn)) {
      if (typeof e.asn === "number") {
        if (!isInt(e.asn, 0, 4294967295)) return { ok: false, reason: "invalid asn" };
        out.asn = String(e.asn);
      } else if (isId(e.asn)) out.asn = e.asn;
      else return { ok: false, reason: "invalid asn" };
    }
    if (present(e.category)) {
      if (typeof e.category !== "string" || e.category.length > 64 || !LABEL_RE.test(e.category)) return { ok: false, reason: "invalid category" };
      out.category = e.category;
    }
    if (present(e.amount)) {
      if (!isNum(e.amount, -1e15, 1e15)) return { ok: false, reason: "invalid amount" };
      out.amount = e.amount;
    }
    if (present(e.count)) {
      if (!isInt(e.count, 0, 1e6)) return { ok: false, reason: "invalid count" };
      out.count = e.count;
    }
    if (present(e.bytes)) {
      if (!isNum(e.bytes, 0, 1e12)) return { ok: false, reason: "invalid bytes" };
      out.bytes = e.bytes;
    }
    if (present(e.monthsOld)) {
      if (!isNum(e.monthsOld, 0, 1200)) return { ok: false, reason: "invalid monthsOld" };
      out.monthsOld = e.monthsOld;
    }
    if (present(e.untrusted)) {
      if (typeof e.untrusted !== "boolean") return { ok: false, reason: "invalid untrusted" };
      out.untrusted = e.untrusted;
    }
    return { ok: true, event: out };
  } catch {
    return { ok: false, reason: "unreadable event" };
  }
}

const OPT_KEYS = ["mode", "thresholds", "enabled", "now"];
const TH_KEYS = ["warn", "stepup", "throttle", "freeze", "lock"];

/** Throws ConfigError. Returns normalized {mode, thresholds, enabled, now}. */
export function validateOptions(opts, defaults) {
  if (opts === undefined || opts === null) opts = {};
  if (typeof opts !== "object" || Array.isArray(opts)) throw new ConfigError("options must be an object");
  for (const k of Object.keys(opts)) if (!OPT_KEYS.includes(k)) throw new ConfigError(`unknown option: ${k}`);
  let mode = "observe";
  if (Object.hasOwn(opts, "mode")) {
    if (opts.mode !== "observe" && opts.mode !== "enforce") throw new ConfigError("mode must be observe|enforce");
    mode = opts.mode;
  }
  const thresholds = { ...defaults };
  if (opts.thresholds !== undefined) {
    const t = opts.thresholds;
    if (!t || typeof t !== "object" || Array.isArray(t)) throw new ConfigError("thresholds must be an object");
    for (const k of Object.keys(t)) {
      if (!TH_KEYS.includes(k)) throw new ConfigError(`unknown threshold: ${k}`);
      if (typeof t[k] !== "number" || !Number.isFinite(t[k])) throw new ConfigError(`threshold ${k} must be a finite number`);
      thresholds[k] = t[k];
    }
  }
  for (let i = 1; i < TH_KEYS.length; i++) {
    if (!(thresholds[TH_KEYS[i]] > thresholds[TH_KEYS[i - 1]])) throw new ConfigError("thresholds must be strictly increasing");
  }
  let enabled = null;
  if (opts.enabled !== undefined) {
    const en = opts.enabled;
    if (!en || typeof en !== "object" || Array.isArray(en)) throw new ConfigError("enabled must be an object");
    enabled = Object.create(null);
    for (const k of Object.keys(en)) {
      if (typeof en[k] !== "boolean") throw new ConfigError(`enabled.${k} must be boolean`);
      enabled[k] = en[k];
    }
  }
  let now = Date.now();
  if (opts.now !== undefined) {
    if (typeof opts.now !== "number" || !Number.isFinite(opts.now)) throw new ConfigError("now must be a finite number");
    now = opts.now;
  }
  return { mode, thresholds, enabled, now };
}
