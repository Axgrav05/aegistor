// SPDX-License-Identifier: Apache-2.0
// ONE shared operation vocabulary for anomaly-engine, mcp-bridge and the worker.
// Zero dependencies, pure data. Names are lowercase and closed: unknown tools/routes map to null
// (callers must treat null as "do not emit an anomaly event" or fail closed, never guess).

export const OPERATIONS = Object.freeze(["read", "write", "edit", "delete", "export", "auth"]);

/** @param {unknown} op @returns {boolean} */
export const isOperation = (op) => typeof op === "string" && OPERATIONS.includes(op);

/** MCP tool name -> operation. link_receipt modifies an existing expense, so it is an edit. */
export const TOOL_OPERATION = Object.freeze({
  get_budget_status: "read",
  list_expenses: "read",
  add_expense: "write",
  update_expense: "edit",
  link_receipt: "edit",
  delete_expense: "delete",
  export_all: "export",
});

/** Worker "METHOD route-template" -> operation. Templates are those of apps/worker ROUTES. */
export const ROUTE_OPERATION = Object.freeze({
  "GET /v1/state": "read",
  "PUT /v1/state": "write",
  "GET /v1/history": "read",
  "GET /v1/files/:id": "read",
  "PUT /v1/files/:id": "write",
  "DELETE /v1/files/:id": "delete",
  "GET /v1/devices": "read",
  "PUT /v1/devices/:id": "auth",
  "DELETE /v1/devices/:id": "auth",
  "POST /v1/pair": "auth",
  "POST /v1/pair/redeem": "auth",
  "POST /v1/stepup/credential": "auth",
  "GET /v1/stepup/credential": "auth",
  "DELETE /v1/stepup/credential/:id": "auth",
  "POST /v1/stepup/challenge": "auth",
  "POST /v1/stepup/verify": "auth",
  "POST /v1/stepup/consume": "auth",
  "POST /v1/inbox": "write",
  "GET /v1/inbox": "read",
  "DELETE /v1/inbox/:id": "write", // acknowledges a queued proposal after ingest; never vault data, so not the delete class
});

/**
 * Human-only step-up (locked decision 1). A sensitive action needs a short-lived token minted from a fresh WebAuthn
 * assertion (userVerification required); agents can never obtain one. Closed action classes; a step-up token is bound to ONE.
 *  delete            removing stored data
 *  export            bulk plaintext/ciphertext export
 *  key_change        DEK rotation, passphrase change, passkey/credential/device add or revoke, step-up credential changes
 *  agent_permission  agent permission template changes and agent key allowlist edits (no worker route exists yet:
 *                    AGENT_KEYS is a static secret in v1; any future route MUST be declared here)
 */
export const STEPUP_ACTIONS = Object.freeze(["delete", "export", "key_change", "agent_permission"]);

/** @param {unknown} a @returns {boolean} */
export const isStepupAction = (a) => typeof a === "string" && STEPUP_ACTIONS.includes(a);

/**
 * Worker "METHOD route-template" -> required step-up action, or null when none is required. EVERY worker route must be
 * declared (a parity test enforces it), so a new sensitive route cannot ship without a decision.
 * Notes: POST /v1/pair grants at most rw (never admin) and a paired device still cannot mint a step-up token without an
 * enrolled passkey, so it is declared null. POST /v1/stepup/credential is exempt ONLY while zero credentials are enrolled
 * (first enrollment, trust on first use); afterwards it needs key_change.
 */
export const ROUTE_STEPUP = Object.freeze({
  "GET /v1/state": null,
  "PUT /v1/state": null,
  "GET /v1/history": null,
  "GET /v1/files/:id": null,
  "PUT /v1/files/:id": null,
  "DELETE /v1/files/:id": "delete",
  "GET /v1/devices": null,
  "PUT /v1/devices/:id": "key_change",
  "DELETE /v1/devices/:id": "key_change",
  "POST /v1/pair": null,
  "POST /v1/pair/redeem": null,
  "POST /v1/stepup/credential": "key_change",
  "GET /v1/stepup/credential": null,
  "DELETE /v1/stepup/credential/:id": "key_change",
  "POST /v1/stepup/challenge": null,
  "POST /v1/stepup/verify": null,
  "POST /v1/stepup/consume": null,
  "POST /v1/inbox": null,
  "GET /v1/inbox": null,
  "DELETE /v1/inbox/:id": null,
});

/** MCP tool -> step-up action. Agents (MCP bridge) can never hold a step-up token; these stay human-only / need approval. */
export const TOOL_STEPUP = Object.freeze({
  get_budget_status: null,
  list_expenses: null,
  add_expense: null,
  update_expense: null,
  link_receipt: null,
  delete_expense: "delete",
  export_all: "export",
});

/**
 * @param {string} method @param {string} route route template
 * @returns {string|null|undefined} action, null (none required) or undefined (UNDECLARED: callers must fail closed)
 */
export function stepupForRoute(method, route) {
  if (typeof method !== "string" || typeof route !== "string") return undefined;
  const k = `${method.toUpperCase()} ${route}`;
  return Object.hasOwn(ROUTE_STEPUP, k) ? ROUTE_STEPUP[k] : undefined;
}

/** @param {string} tool @returns {string|null|undefined} */
export function stepupForTool(tool) {
  return typeof tool === "string" && Object.hasOwn(TOOL_STEPUP, tool) ? TOOL_STEPUP[tool] : undefined;
}

/** @param {string} tool @returns {string|null} */
export function opForTool(tool) {
  return typeof tool === "string" && Object.hasOwn(TOOL_OPERATION, tool) ? TOOL_OPERATION[tool] : null;
}

/** @param {string} method @param {string} route route template, e.g. "/v1/files/:id" @returns {string|null} */
export function opForRoute(method, route) {
  if (typeof method !== "string" || typeof route !== "string") return null;
  const k = `${method.toUpperCase()} ${route}`;
  return Object.hasOwn(ROUTE_OPERATION, k) ? ROUTE_OPERATION[k] : null;
}
