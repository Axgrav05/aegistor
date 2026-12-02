// SPDX-License-Identifier: Apache-2.0
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  BUILTIN_RULES, validateRules, score, createState, learn, resetState,
  serializeState, deserializeState, LIMITS, validateEvent, ConfigError, StateError,
} from "../src/index.js";

const T0 = Date.UTC(2026, 0, 5, 12, 0, 0); // Monday noon UTC
const MIN = 60000;
const ev = (o = {}) => ({
  ts: T0, layer: "edge", actor: { kind: "human", id: "u1" }, deviceId: "d1", tokenId: "t1",
  asn: 7922, country: "US", op: "read", outcome: "ok", ...o,
});
const ids = (r) => r.hits.map((h) => h.ruleId);
const enforce = { mode: "enforce" };

/** A baseline: 10 days, 9:00-21:59 UTC, one device/ASN/country, amounts ~ 10-30 in "food". */
function baseline() {
  const s = createState();
  let seed = 7;
  const rnd = () => ((seed = (seed * 1103515245 + 12345) % 2147483648) / 2147483648);
  for (let d = 0; d < 10; d++) {
    for (let h = 9; h < 22; h++) {
      const ts = T0 - (10 - d) * 86400000 + (h - 12) * 3600000 + Math.floor(rnd() * 3000000);
      learn(s, ev({ ts, layer: "client", op: "write", amount: 10 + Math.floor(rnd() * 20), category: "food" }));
    }
  }
  return s;
}

test("builtin rules validate; bad rules reported", () => {
  assert.deepEqual(validateRules(BUILTIN_RULES), []);
  assert.ok(validateRules([{ id: "x" }]).length > 0);
  assert.throws(() => score(createState(), ev(), [{ id: "x" }]));
});

test("write-burst", () => {
  const s = createState();
  for (let i = 0; i < 14; i++) learn(s, ev({ ts: T0 + i * 1000 + (i % 3) * 137, op: "write" }));
  const r = score(s, ev({ ts: T0 + 14500, op: "write" }), BUILTIN_RULES, enforce);
  assert.ok(ids(r).includes("write-burst"));
  const calm = score(s, ev({ ts: T0 + 10 * MIN, op: "write" }), BUILTIN_RULES, enforce);
  assert.ok(!ids(calm).includes("write-burst"));
});

test("bulk-delete", () => {
  const s = createState();
  assert.ok(ids(score(s, ev({ layer: "client", op: "delete", count: 10 }), BUILTIN_RULES)).includes("bulk-delete"));
  assert.ok(!ids(score(s, ev({ layer: "client", op: "delete", count: 9 }), BUILTIN_RULES)).includes("bulk-delete"));
});

test("new-device (only after a baseline exists)", () => {
  const s = baseline();
  assert.ok(ids(score(s, ev({ deviceId: "dNEW" }), BUILTIN_RULES)).includes("new-device"));
  assert.ok(!ids(score(s, ev(), BUILTIN_RULES)).includes("new-device"));
  assert.ok(!ids(score(createState(), ev({ deviceId: "first" }), BUILTIN_RULES)).includes("new-device"));
});

test("new-network: ASN or country for known device", () => {
  const s = baseline();
  const a = score(s, ev({ asn: 9999 }), BUILTIN_RULES);
  const c = score(s, ev({ country: "RO" }), BUILTIN_RULES);
  assert.ok(ids(a).includes("new-network") && a.hits[0].detail.newAsn);
  assert.ok(ids(c).includes("new-network") && c.hits[0].detail.newCountry);
});

test("scope-probing: repeated denied calls", () => {
  const s = createState();
  for (let i = 0; i < 4; i++) learn(s, ev({ ts: T0 + i * 7000, outcome: "denied" }));
  assert.ok(ids(score(s, ev({ ts: T0 + 30000, outcome: "denied" }), BUILTIN_RULES)).includes("scope-probing"));
  assert.ok(!ids(score(s, ev({ ts: T0 + 30000, outcome: "ok" }), BUILTIN_RULES)).includes("scope-probing"));
  assert.ok(!ids(score(s, ev({ ts: T0 + 20 * MIN, outcome: "denied" }), BUILTIN_RULES)).includes("scope-probing"));
});

test("odd-hours vs learned baseline", () => {
  const s = baseline();
  const night = Date.UTC(2026, 0, 5, 3, 0, 0);
  assert.ok(ids(score(s, ev({ ts: night }), BUILTIN_RULES)).includes("odd-hours"));
  assert.ok(!ids(score(s, ev({ ts: T0 }), BUILTIN_RULES)).includes("odd-hours"));
  // Not enough samples: no hit
  assert.ok(!ids(score(createState(), ev({ ts: night }), BUILTIN_RULES)).includes("odd-hours"));
});

test("amount-outlier uses median/MAD and resists a polluted baseline", () => {
  const s = baseline();
  for (let i = 0; i < 3; i++) learn(s, ev({ layer: "client", amount: 100000, category: "food" })); // few extremes
  const big = score(s, ev({ layer: "client", op: "write", amount: 900, category: "food" }), BUILTIN_RULES);
  assert.ok(ids(big).includes("amount-outlier"));
  const ok = score(s, ev({ layer: "client", op: "write", amount: 22, category: "food" }), BUILTIN_RULES);
  assert.ok(!ids(ok).includes("amount-outlier"));
  const unknownCat = score(s, ev({ layer: "client", amount: 9e9, category: "never" }), BUILTIN_RULES);
  assert.ok(!ids(unknownCat).includes("amount-outlier"));
});

test("old-month-edit", () => {
  const s = createState();
  assert.ok(ids(score(s, ev({ layer: "client", op: "edit", monthsOld: 3 }), BUILTIN_RULES)).includes("old-month-edit"));
  assert.ok(!ids(score(s, ev({ layer: "client", op: "edit", monthsOld: 0 }), BUILTIN_RULES)).includes("old-month-edit"));
});

test("export-attempt", () => {
  const r = score(createState(), ev({ op: "export" }), BUILTIN_RULES, enforce);
  assert.ok(ids(r).includes("export-attempt"));
  assert.equal(r.decision, "stepup");
});

test("agent-regularity: metronome flagged, human jitter not", () => {
  const s = createState();
  for (let i = 0; i < 7; i++) learn(s, ev({ ts: T0 + i * 5000, actor: { kind: "agent", id: "a" } }));
  assert.ok(ids(score(s, ev({ ts: T0 + 35000 }), BUILTIN_RULES)).includes("agent-regularity"));
  const h = createState();
  const gaps = [3000, 11000, 4000, 25000, 7000, 16000, 2500];
  let t = T0;
  for (const g of gaps) { learn(h, ev({ ts: t })); t += g; }
  assert.ok(!ids(score(h, ev({ ts: t }), BUILTIN_RULES)).includes("agent-regularity"));
});

test("write-after-untrusted-read (prompt-injection pattern)", () => {
  const s = createState();
  learn(s, ev({ ts: T0, layer: "client", op: "read", untrusted: true }));
  for (let i = 1; i <= 4; i++) learn(s, ev({ ts: T0 + i * 4000 + i * i * 100, layer: "client", op: "write" }));
  const r = score(s, ev({ ts: T0 + 25000, layer: "client", op: "write" }), BUILTIN_RULES);
  assert.ok(ids(r).includes("write-after-untrusted-read"));
  // same writes without untrusted read: no hit
  const s2 = createState();
  for (let i = 1; i <= 4; i++) learn(s2, ev({ ts: T0 + i * 4000, layer: "client", op: "write" }));
  assert.ok(!ids(score(s2, ev({ ts: T0 + 25000, layer: "client", op: "write" }), BUILTIN_RULES)).includes("write-after-untrusted-read"));
});

test("observe mode never escalates but reports wouldDecide", () => {
  const s = baseline();
  const e = ev({ layer: "client", op: "export", deviceId: "evil", country: "RO", ts: Date.UTC(2026, 0, 5, 3) });
  const o = score(s, e, BUILTIN_RULES, { mode: "observe" });
  assert.equal(o.decision, "log");
  assert.notEqual(o.wouldDecide, "log");
  assert.equal(score(s, e, BUILTIN_RULES).decision, "log"); // default observe
  assert.notEqual(score(s, e, BUILTIN_RULES, enforce).decision, "log");
});

test("per-rule enable flags (rule.enabled and opts.enabled)", () => {
  const e = ev({ op: "export" });
  assert.equal(ids(score(createState(), e, BUILTIN_RULES, { enabled: { "export-attempt": false } })).length, 0);
  const off = BUILTIN_RULES.map((r) => (r.id === "export-attempt" ? { ...r, enabled: false } : r));
  assert.equal(ids(score(createState(), e, off)).length, 0);
});

test("false-positive sanity: a normal week scores low", () => {
  const s = baseline();
  let seed = 99;
  const rnd = () => ((seed = (seed * 1103515245 + 12345) % 2147483648) / 2147483648);
  let max = 0, flagged = 0, n = 0;
  for (let d = 0; d < 7; d++) {
    for (let h = 9; h < 22; h++) {
      const ts = T0 + d * 86400000 + (h - 12) * 3600000 + Math.floor(rnd() * 3000000);
      const e = ev({ ts, layer: "client", op: "write", amount: 10 + Math.floor(rnd() * 20), category: "food", monthsOld: 0 });
      for (const layer of ["client", "edge"]) {
        const r = score(s, { ...e, layer }, BUILTIN_RULES, enforce);
        max = Math.max(max, r.score); n++;
        if (r.decision !== "log") flagged++;
      }
      learn(s, e);
    }
  }
  assert.ok(max < 20, `max score ${max}`);
  assert.equal(flagged, 0, `${flagged}/${n} flagged`);
});

test("ladder threshold edges and custom thresholds", () => {
  const rules = (w) => [{ id: "r", description: "", layer: "any", when: { test: "always" }, weight: w, action: "log" }];
  const th = { warn: 10, stepup: 20, throttle: 30, freeze: 40, lock: 50 };
  const dec = (w) => score(createState(), ev(), rules(w), { mode: "enforce", thresholds: th }).decision;
  assert.equal(dec(9.99), "log");
  assert.equal(dec(10), "warn");
  assert.equal(dec(19.99), "warn");
  assert.equal(dec(20), "stepup");
  assert.equal(dec(30), "throttle");
  assert.equal(dec(40), "freeze");
  assert.equal(dec(49), "freeze");
  assert.equal(dec(50), "lock");
  assert.equal(dec(1000), "lock");
  // defaults
  assert.equal(score(createState(), ev(), rules(19), enforce).decision, "log");
  assert.equal(score(createState(), ev(), rules(20), enforce).decision, "warn");
});

test("state round trip, reset, caps, privacy", () => {
  const s = baseline();
  const copy = deserializeState(serializeState(s));
  assert.deepEqual(copy, s);
  const e = ev({ deviceId: "x", ts: Date.UTC(2026, 0, 5, 3) });
  assert.deepEqual(score(copy, e, BUILTIN_RULES, enforce), score(s, e, BUILTIN_RULES, enforce));
  assert.throws(() => deserializeState('{"v":2}'));

  resetState(s);
  assert.equal(s.hoursTotal, 0);
  assert.equal(Object.keys(s.devices).length, 0);
  assert.equal(s.recent.length, 0);

  const big = createState();
  for (let i = 0; i < 3000; i++) {
    learn(big, ev({ ts: T0 + i * 1000, deviceId: "d" + (i % 200), asn: i, category: "c" + (i % 300), amount: i, country: "C" + i }));
  }
  assert.ok(big.recent.length <= LIMITS.recent);
  assert.ok(Object.keys(big.devices).length <= LIMITS.devices);
  assert.ok(Object.keys(big.cats).length <= LIMITS.categories);
  for (const d of Object.values(big.devices)) assert.ok(d.asns.length <= LIMITS.netsPerDevice);

  const priv = createState();
  learn(priv, ev({ ip: "203.0.113.9", merchant: "SECRET-SHOP", note: "private" }));
  assert.ok(!serializeState(priv).includes("203.0.113.9"));
  assert.ok(!serializeState(priv).includes("SECRET"));
});

test("score is pure and deterministic", () => {
  const s = baseline();
  const before = serializeState(s);
  const e = ev({ layer: "client", op: "export", ts: Date.UTC(2026, 0, 5, 3) });
  const a = score(s, e, BUILTIN_RULES, enforce);
  const b = score(s, e, BUILTIN_RULES, enforce);
  assert.deepEqual(a, b);
  assert.equal(serializeState(s), before);
});

// ---- security regression tests ----
const clean = () => assert.equal(({}).last, undefined) || assert.equal(Object.prototype.last, undefined);

test("proto keys: __proto__/constructor categories and devices do not throw or pollute", () => {
  for (const key of ["__proto__", "constructor", "toString", "hasOwnProperty"]) {
    const s = baseline();
    for (let i = 0; i < 12; i++) learn(s, ev({ layer: "client", category: key, amount: 100, deviceId: key, ts: T0 + i }));
    assert.doesNotThrow(() => score(s, ev({ layer: "client", category: key, amount: 5 }), BUILTIN_RULES));
    assert.doesNotThrow(() => learn(s, ev({ category: key, amount: 5, deviceId: key })));
    const fresh = baseline();
    const r = score(fresh, ev({ deviceId: key }), BUILTIN_RULES);
    assert.ok(ids(r).includes("new-device"), key);
    learn(fresh, ev({ deviceId: key, ts: 777 }));
    assert.equal(({}).last, undefined);
    assert.equal(Object.getPrototypeOf({}), Object.prototype);
    assert.equal(Object.hasOwn(Object.prototype, "asns"), false);
    // round trip survives
    assert.deepEqual(deserializeState(serializeState(s)), s);
  }
  clean();
});

test("event validation: invalid events never throw and return invalid result", () => {
  const bads = [null, undefined, 5, "x", [], {}, ev({ ts: NaN }), ev({ ts: undefined }), ev({ ts: "1" }), ev({ ts: 1.5 }),
    ev({ ts: 9e15 }), ev({ ts: Date.now() + 3600000 }), ev({ op: "nuke" }), ev({ op: 5 }), ev({ amount: "100" }),
    ev({ amount: Infinity }), ev({ count: "100" }), ev({ count: -1 }), ev({ deviceId: "a".repeat(65) }),
    ev({ deviceId: "bad id!" }), ev({ category: "x".repeat(65) }), ev({ category: "a\u0000b" }),
    ev({ actor: { kind: "root", id: "x" } }), ev({ outcome: "maybe" }), ev({ layer: "x" }), ev({ asn: {} }), ev({ untrusted: "true" }),
    ev({ country: ["US"] }), ev({ monthsOld: NaN })];
  const s = createState();
  for (const b of bads) {
    let r;
    assert.doesNotThrow(() => { r = score(s, b, BUILTIN_RULES, enforce); });
    assert.equal(r.invalid, true);
    assert.equal(r.score, 0);
    assert.equal(r.decision, "log");
    assert.ok(typeof r.reason === "string");
    assert.doesNotThrow(() => learn(createState(), b));
  }
  // valid: op case-insensitive, numeric asn ok
  assert.ok(ids(score(createState(), ev({ layer: "client", op: "Delete", count: 100 }), BUILTIN_RULES)).includes("bulk-delete"));
  assert.equal(validateEvent(ev({ asn: 7922 })).ok, true);
  assert.equal(score(createState(), ev({ layer: "client", op: "delete", count: "100" }), BUILTIN_RULES).invalid, true);
});

test("future / NaN ts do not wipe the window or skew hoursTotal", () => {
  const s = createState();
  for (let i = 0; i < 20; i++) learn(s, ev({ ts: T0 + i, op: "write" }));
  learn(s, ev({ ts: 9e15 }));
  learn(s, ev({ ts: NaN }));
  learn(s, ev({ ts: T0 + 3600000 * 24 * 400 }), { now: T0 });
  assert.equal(s.recent.filter((r) => !r.invalid).length, 20);
  for (let i = 0; i < 60; i++) learn(s, ev({ ts: NaN }));
  assert.equal(s.hoursTotal, 20);
  assert.equal(s.hoursTotal, s.hours.reduce((a, b) => a + b, 0));
  // `now` option bounds future ts
  assert.equal(score(s, ev({ ts: T0 + 10 * MIN }), BUILTIN_RULES, { now: T0 }).invalid, true);
  assert.equal(score(s, ev({ ts: T0 + 1000 }), BUILTIN_RULES, { now: T0 }).invalid, undefined);
});

test("malformed-event rule flags repeated invalids from one actor", () => {
  const s = createState();
  const bad = ev({ op: "nuke" });
  const o = { mode: "enforce", now: T0 };
  for (let i = 0; i < 4; i++) learn(s, bad, { now: T0 + i });
  const r = score(s, bad, BUILTIN_RULES, o);
  assert.ok(ids(r).includes("malformed-event"));
  assert.equal(r.invalid, true);
  const other = score(s, ev({ op: "nuke", actor: { kind: "human", id: "someone-else" } }), BUILTIN_RULES, o);
  assert.deepEqual(other.hits, []);
  assert.deepEqual(score(createState(), bad, BUILTIN_RULES, o).hits, []);
});

test("baselines learn only from human ok events", () => {
  const s = createState();
  for (let i = 0; i < 30; i++) {
    learn(s, ev({ ts: T0 + i, actor: { kind: "agent", id: "ag" }, deviceId: "agentdev", category: "x", amount: 5 }));
    learn(s, ev({ ts: T0 + i, outcome: "denied", deviceId: "denieddev", category: "y", amount: 5 }));
    learn(s, ev({ ts: T0 + i, untrusted: true, actor: { kind: "agent", id: "ag" } }));
  }
  assert.equal(s.hoursTotal, 0);
  assert.equal(Object.keys(s.devices).length, 0);
  assert.equal(Object.keys(s.cats).length, 0);
  assert.equal(s.recent.length, 90);
  learn(s, ev({ ts: T0, category: "x", amount: 5 }));
  assert.equal(s.hoursTotal, 1);
});

test("caps refuse instead of evicting, set capped flag", () => {
  const s = createState();
  for (let i = 0; i < LIMITS.categories; i++) learn(s, ev({ ts: T0 + i, category: "legit" + i, amount: 10, deviceId: "dev" + (i % LIMITS.devices) }));
  assert.equal(s.capped, false);
  const keep = serializeState(s);
  for (let i = 0; i < 100; i++) learn(s, ev({ ts: T0 + 500 + i, category: "evil" + i, amount: 10, deviceId: "evil" + i }));
  assert.equal(s.capped, true);
  for (let i = 0; i < LIMITS.categories; i++) assert.ok(Object.hasOwn(s.cats, "legit" + i));
  for (let i = 0; i < LIMITS.devices; i++) assert.ok(Object.hasOwn(s.devices, "dev" + i));
  assert.equal(Object.keys(s.cats).length, LIMITS.categories);
  assert.ok(keep.length > 0);
  const n = createState();
  for (let i = 0; i < 30; i++) learn(n, ev({ ts: T0 + i, asn: 1000 + i, country: "C" + i }));
  assert.equal(n.devices.d1.asns.length, LIMITS.netsPerDevice);
  assert.ok(n.devices.d1.asns.includes("1000"));
  assert.equal(n.capped, true);
  assert.deepEqual(deserializeState(serializeState(s)), s);
});

test("rotating tokenId cannot split burst or probing counts", () => {
  const s = createState();
  for (let i = 0; i < 14; i++) learn(s, ev({ ts: T0 + i * 1000 + (i % 3) * 137, op: "write", tokenId: "tok" + i }));
  const r = score(s, ev({ ts: T0 + 14500, op: "write", tokenId: "tokX" }), BUILTIN_RULES, enforce);
  assert.ok(ids(r).includes("write-burst"));
  const p = createState();
  for (let i = 0; i < 4; i++) learn(p, ev({ ts: T0 + i * 7000, outcome: "denied", tokenId: "p" + i }));
  assert.ok(ids(score(p, ev({ ts: T0 + 30000, outcome: "denied", tokenId: "pz" }), BUILTIN_RULES)).includes("scope-probing"));
});

test("options validation", () => {
  const s = createState();
  const E = ev();
  for (const o of [{ mode: "enfroce" }, { mode: undefined }, { mode: null }, { mode: "" }, { bogus: 1 }, [],
    { thresholds: { warn: NaN } }, { thresholds: { lock: undefined } }, { thresholds: { stepup: "40" } },
    { thresholds: { warn: 50 } }, { thresholds: { foo: 1 } }, { thresholds: null }, { enabled: { x: "no" } }, { now: NaN }]) {
    assert.throws(() => score(s, E, BUILTIN_RULES, o), ConfigError, JSON.stringify(o));
  }
  assert.equal(score(s, E, BUILTIN_RULES).mode, "observe");
  assert.equal(score(s, E, BUILTIN_RULES, {}).mode, "observe");
  assert.equal(score(s, E, BUILTIN_RULES, { thresholds: { warn: 5 } }).mode, "observe");
  // opts.enabled with proto-like rule id is harmless
  assert.doesNotThrow(() => score(s, E, BUILTIN_RULES, { enabled: { __proto__: { "export-attempt": false } } }));
});

test("deserializeState strictly validates", () => {
  const good = JSON.parse(serializeState(baseline()));
  const mut = (f) => { const c = structuredClone(good); f(c); return c; };
  const cases = [
    (c) => { c.devices = null; }, (c) => { c.cats = []; }, (c) => { c.hoursTotal = "5"; }, (c) => { c.hoursTotal = 1; },
    (c) => { c.hours[0] = -1; }, (c) => { c.hours = [1]; }, (c) => { c.recent = {}; }, (c) => { c.recent[0].ts = "x"; },
    (c) => { c.tzOffsetMinutes = "0"; }, (c) => { c.capped = 1; },
    (c) => { c.devices.d1.asns = "x"; }, (c) => { c.devices.d1.first = null; }, (c) => { c.cats.food = ["a"]; },
    (c) => { c.cats.food = null; }, (c) => { c.v = 2; },
    (c) => { for (let i = 0; i < 60; i++) c.devices["x" + i] = { first: 1, last: 1, asns: [], countries: [] }; },
  ];
  for (const f of cases) assert.throws(() => deserializeState(mut(f)), StateError);
  for (const bad of ["not json", "null", "[]", "5", null, undefined]) assert.throws(() => deserializeState(bad), StateError);
  // a hostile __proto__ key in JSON does not pollute
  const h = deserializeState('{"v":1,"tzOffsetMinutes":0,"hours":' + JSON.stringify(new Array(24).fill(0)) + ',"hoursTotal":0,"devices":{"__proto__":{"first":1,"last":2,"asns":[],"countries":[]}},"cats":{},"recent":[]}');
  assert.equal(Object.getPrototypeOf(({})).first, undefined);
  assert.ok(Object.hasOwn(h.devices, "__proto__"));
  assert.doesNotThrow(() => deserializeState(mut(() => {})));
});
