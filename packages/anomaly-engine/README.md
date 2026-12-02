# @aegistor/anomaly-engine

Declarative anomaly scoring for Aegistor. Pure functions plus a JSON-serializable baseline state. Zero dependencies, no I/O, no clock, no network. Node 22, ES modules. Run tests with `npm test` (`node --test "test/*.test.js"`).

## API

```js
import { BUILTIN_RULES, createState, learn, score, serializeState, deserializeState, resetState } from "@aegistor/anomaly-engine";

const state = createState({ tzOffsetMinutes: -300 });   // hours are bucketed in this offset
const r = score(state, event, BUILTIN_RULES, { mode: "observe" });
// { score, hits:[{ruleId,weight,action,detail}], decision, wouldDecide, mode }
learn(state, event);                                     // call AFTER score() for the same event
const saved = serializeState(state);                     // caller encrypts before storing
```

- `score(state, event, rules, opts)` never mutates `state`. `opts`: `mode` ("observe" default | "enforce"), `thresholds`, `enabled` (`{ruleId:false}`).
- `learn(state, event)` mutates and returns `state`. Baselines learn only from `outcome:"ok"` events; the short window history learns every event. Do not learn events you already judged malicious.
- `resetState(state)` wipes everything learned (the user-facing "reset"). `deserializeState` validates the shape.
- `validateRules(rules)` returns a list of problems; `score` throws on invalid rules.

## Event shape

`{ts (epoch ms), layer:"edge"|"client", actor:{kind:"human"|"agent", id}, deviceId, tokenId, ip?, asn?, country?, op, amount?, category?, count?, bytes?, outcome:"ok"|"denied"|"error"}` plus two optional client-layer fields: `monthsOld` (age of the entry touched) and `untrusted` (true when the op read an untrusted-source item such as a receipt). Suggested ops: `read write edit delete export auth`. `ip` is accepted and never stored.

## Rule format (plain JSON)

```json
{ "id": "write-burst", "description": "...", "layer": "any",
  "when": { "op": "write", "outcome": "ok", "test": "window_count" },
  "window": { "seconds": 60 }, "threshold": 15, "params": {}, "weight": 25, "action": "throttle" }
```

- `layer`: `edge`, `client` or `any`; the rule is skipped for events of another layer.
- `when`: filters (`op` string or array, `outcome`, `actorKind`, `untrusted`) plus `test`, one of `always`, `field_gte` (needs `when.field`), `window_count`, `new_device`, `new_network`, `odd_hour`, `amount_outlier`, `regularity`, `after_untrusted`.
- `window.seconds`, `threshold`, `params` (`minSamples`, `minEvents`) tune the test. Windows are scoped per `tokenId` (fallback actor id).
- `weight`: points added to the score. `action`: minimum ladder level the rule asks for (floor).
- `enabled:false` on a rule disables it.

Built-ins: `write-burst`, `bulk-delete`, `new-device`, `new-network`, `scope-probing`, `odd-hours`, `amount-outlier` (modified z = 0.6745*|x-median|/MAD, threshold 6), `old-month-edit`, `export-attempt`, `agent-regularity` (coefficient of variation of gaps < 0.05), `write-after-untrusted-read`.

## Decisions

Ladder: `log < warn < stepup < throttle < freeze < lock`. Decision = max(score ladder, highest hit `action`). Default score thresholds `{warn:20, stepup:40, throttle:60, freeze:80, lock:100}` (a score exactly at a threshold reaches that level). In `observe` mode `decision` is always `"log"`; `wouldDecide` shows what enforce would do, for false-positive measurement.

## Tuning

Run observe-only for ~2 weeks, review `wouldDecide`/hits, adjust thresholds and weights, then switch to `enforce` and enable rules one by one via `enabled`. Rules are data: copy `BUILTIN_RULES`, edit, pass your array.

## Privacy

- Only numeric and identifier fields in the event shape are read; unknown fields are ignored and never stored.
- Hits carry numeric detail only (counts, z-scores, hours). No categories, merchants, notes or IPs in output.
- State holds: hour histogram, device ids with ASN/country lists, per-category amount lists (category is an opaque string; hash it client-side if it is sensitive), and a compact recent-event window. The caller MUST encrypt state at rest, let the user view/reset it, and never send it or detector output off the user's deployment. No third-party analytics.

## Memory caps

500 recent events (24h), 50 devices, 20 ASNs and 20 countries per device, 100 categories, 200 amounts per category (see `LIMITS`).

## Limits

Heuristics only; all signals are spoofable (agent browsers run inside the user's session). Combine, never block on one. Cold start: odd-hours and amount-outlier stay silent until enough samples; new-device is silent until one device is known. A slow attacker staying under thresholds is not caught; poisoning the baseline is possible if hostile events are learned. Timing regularity is a hint only. Timestamps are caller supplied, so clock skew or replay is the caller's concern.
