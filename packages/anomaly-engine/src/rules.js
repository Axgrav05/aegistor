// SPDX-License-Identifier: Apache-2.0

export const LADDER = Object.freeze(["log", "warn", "stepup", "throttle", "freeze", "lock"]);

/**
 * Built-in rules (plain JSON). `when` filters events; `when.test` picks the
 * evaluator; `window.seconds`, `threshold` and `params` tune it. `action` is the
 * minimum ladder level the rule asks for (enforce mode only).
 */
export const BUILTIN_RULES = Object.freeze([
  { id: "write-burst", description: "Many writes in a short window", layer: "any",
    when: { op: "write", outcome: "ok", test: "window_count" }, window: { seconds: 60 }, threshold: 15, weight: 25, action: "throttle" },
  { id: "bulk-delete", description: "Delete touching many items at once", layer: "client",
    when: { op: "delete", test: "field_gte", field: "count" }, threshold: 10, weight: 45, action: "stepup" },
  { id: "new-device", description: "Device never seen before (after baseline exists)", layer: "edge",
    when: { test: "new_device" }, weight: 25, action: "stepup" },
  { id: "new-network", description: "Known device from new ASN or country", layer: "edge",
    when: { test: "new_network" }, weight: 25, action: "warn" },
  { id: "scope-probing", description: "Repeated denied calls", layer: "any",
    when: { outcome: "denied", test: "window_count" }, window: { seconds: 300 }, threshold: 5, weight: 40, action: "freeze" },
  { id: "odd-hours", description: "Activity at an hour rarely seen in the baseline", layer: "any",
    when: { test: "odd_hour" }, threshold: 0.02, params: { minSamples: 50 }, weight: 20, action: "warn" },
  { id: "amount-outlier", description: "Amount far from the learned per-category distribution (median/MAD)", layer: "client",
    when: { test: "amount_outlier" }, threshold: 6, params: { minSamples: 10 }, weight: 30, action: "warn" },
  { id: "old-month-edit", description: "Edit or delete of entries in old months", layer: "client",
    when: { op: ["edit", "delete"], test: "field_gte", field: "monthsOld" }, threshold: 2, weight: 30, action: "stepup" },
  { id: "export-attempt", description: "Export requested", layer: "any",
    when: { op: "export", test: "always" }, weight: 50, action: "stepup" },
  { id: "agent-regularity", description: "Suspiciously regular inter-event timing", layer: "any",
    when: { test: "regularity" }, window: { seconds: 600 }, threshold: 0.05, params: { minEvents: 8 }, weight: 20, action: "warn" },
  { id: "malformed-event", description: "Repeated invalid events from one actor (evaluated only for invalid events)", layer: "any",
    when: { test: "malformed_events" }, window: { seconds: 300 }, threshold: 5, weight: 30, action: "warn" },
  { id: "write-after-untrusted-read", description: "Burst of writes right after reading an untrusted-source item", layer: "client",
    when: { op: "write", outcome: "ok", test: "after_untrusted" }, window: { seconds: 300 }, threshold: 5, weight: 55, action: "throttle" },
]);

const TESTS = new Set(["window_count", "field_gte", "new_device", "new_network", "odd_hour",
  "amount_outlier", "regularity", "after_untrusted", "always", "malformed_events"]);

/** @returns {string[]} list of problems (empty when valid) */
export function validateRules(rules) {
  const errs = [];
  if (!Array.isArray(rules)) return ["rules must be an array"];
  const seen = new Set();
  rules.forEach((r, i) => {
    const p = `rule[${i}]`;
    if (!r || typeof r !== "object") return errs.push(`${p}: not an object`);
    if (!r.id || typeof r.id !== "string") errs.push(`${p}: id required`);
    else if (seen.has(r.id)) errs.push(`${p}: duplicate id ${r.id}`);
    else seen.add(r.id);
    if (!["edge", "client", "any"].includes(r.layer)) errs.push(`${p}: layer must be edge|client|any`);
    if (!r.when || !TESTS.has(r.when.test)) errs.push(`${p}: when.test must be one of ${[...TESTS].join(",")}`);
    if (!Number.isFinite(r.weight) || r.weight < 0) errs.push(`${p}: weight must be >= 0`);
    if (!LADDER.includes(r.action)) errs.push(`${p}: action must be one of ${LADDER.join(",")}`);
    const t = r.when?.test;
    if (["window_count", "regularity", "after_untrusted", "malformed_events"].includes(t) && !(r.window?.seconds > 0)) errs.push(`${p}: window.seconds required`);
    if (["window_count", "field_gte", "odd_hour", "amount_outlier", "regularity", "after_untrusted", "malformed_events"].includes(t) && !Number.isFinite(r.threshold)) errs.push(`${p}: threshold required`);
    if (t === "field_gte" && !r.when.field) errs.push(`${p}: when.field required`);
  });
  return errs;
}
