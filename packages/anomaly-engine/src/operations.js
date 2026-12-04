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
});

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
