// SPDX-License-Identifier: Apache-2.0
import test from "node:test";
import assert from "node:assert/strict";
import { OPERATIONS, OPS, isOperation, TOOL_OPERATION, ROUTE_OPERATION, opForTool, opForRoute, BUILTIN_RULES, validateEvent } from "../src/index.js";

test("vocabulary is exactly the six canonical operations and validator uses the same list", () => {
  assert.deepEqual([...OPERATIONS], ["read", "write", "edit", "delete", "export", "auth"]);
  assert.equal(OPS, OPERATIONS);
  assert.ok(Object.isFrozen(OPERATIONS) && Object.isFrozen(TOOL_OPERATION) && Object.isFrozen(ROUTE_OPERATION));
});

test("every mapping value is canonical and every op is accepted by validateEvent", () => {
  for (const op of [...Object.values(TOOL_OPERATION), ...Object.values(ROUTE_OPERATION)]) assert.ok(isOperation(op), op);
  for (const op of OPERATIONS) {
    assert.equal(validateEvent({ ts: 1, layer: "edge", actor: { kind: "agent", id: "a" }, op, outcome: "ok" }, 2).ok, true, op);
  }
});

test("built-in rules only reference canonical operations", () => {
  for (const r of BUILTIN_RULES) {
    const ops = r.when.op === undefined ? [] : [].concat(r.when.op);
    for (const op of ops) assert.ok(isOperation(op), `${r.id}: ${op}`);
  }
});

test("lookups fail closed to null and ignore prototype keys", () => {
  assert.equal(opForTool("nope"), null);
  assert.equal(opForTool("__proto__"), null);
  assert.equal(opForTool("constructor"), null);
  assert.equal(opForRoute("GET", "/v1/unknown"), null);
  assert.equal(opForRoute("get", "/v1/state"), "read");
  assert.equal(opForRoute(undefined, "/v1/state"), null);
  assert.equal(isOperation("READ"), false);
  assert.equal(isOperation(undefined), false);
});

import { STEPUP_ACTIONS, ROUTE_STEPUP, TOOL_STEPUP, stepupForRoute, stepupForTool, isStepupAction } from "../src/index.js";

test("step-up declarations: closed actions, every route/tool mapped, delete and export classes required", () => {
  assert.ok(Object.isFrozen(STEPUP_ACTIONS) && Object.isFrozen(ROUTE_STEPUP) && Object.isFrozen(TOOL_STEPUP));
  for (const v of [...Object.values(ROUTE_STEPUP), ...Object.values(TOOL_STEPUP)]) assert.ok(v === null || isStepupAction(v), String(v));
  assert.deepEqual(Object.keys(ROUTE_STEPUP).sort(), Object.keys(ROUTE_OPERATION).sort(), "route step-up and operation tables list the same routes");
  assert.deepEqual(Object.keys(TOOL_STEPUP).sort(), Object.keys(TOOL_OPERATION).sort());
  for (const [k, op] of Object.entries(ROUTE_OPERATION)) if (op === "delete") assert.ok(ROUTE_STEPUP[k], k);
  for (const [k, op] of Object.entries(TOOL_OPERATION)) if (op === "delete" || op === "export") assert.ok(TOOL_STEPUP[k], k);
  assert.equal(stepupForRoute("DELETE", "/v1/files/:id"), "delete");
  assert.equal(stepupForRoute("GET", "/v1/state"), null);
  assert.equal(stepupForRoute("GET", "/v1/unknown"), undefined, "undeclared is distinguishable from not-required");
  assert.equal(stepupForRoute("GET", "__proto__"), undefined);
  assert.equal(stepupForTool("export_all"), "export");
  assert.equal(stepupForTool("constructor"), undefined);
});
