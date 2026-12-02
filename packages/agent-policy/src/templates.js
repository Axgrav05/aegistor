// SPDX-License-Identifier: Apache-2.0
/**
 * Policy templates and a custom builder. Every result is validated; invalid
 * input returns {ok: false, errors, policy: null}.
 */
import { POLICY_KEYS, isPlainObject, validatePolicy } from './validate.js';

/** Scopes that require human approval unless a caller explicitly removes them. */
export const DEFAULT_REQUIRE_APPROVAL = Object.freeze(['write:edit', 'write:receipt']);
/** Default caps for any policy that can write, unless a caller overrides them. */
export const DEFAULT_WRITE_LIMITS = Object.freeze({ writesPerHour: 20, writesTotal: 200 });
export const READ_TOOLS = Object.freeze(['get_budget_status', 'list_expenses']);
const READ_SCOPES = Object.freeze(['read:summary', 'read:expenses']);
const TEMPLATE_KEYS = Object.freeze(['agentId', 'label', 'expiresAt', 'filters', 'limits']);

const fail = (errors) => ({ ok: false, errors, policy: null });

/**
 * Merges caller options over a fresh base and validates the result.
 * @param {Record<string, any>} base
 * @param {unknown} options
 * @param {readonly string[]} allowedKeys
 */
function finish(base, options, allowedKeys) {
  if (!isPlainObject(options)) return fail(['options must be a plain object']);
  const unknown = Object.keys(options)
    .filter((k) => !allowedKeys.includes(k))
    .map((k) => `unknown option: ${k}`);
  if (unknown.length > 0) return fail(unknown);
  const policy = { ...base };
  for (const [key, value] of Object.entries(options)) {
    if (value === undefined) continue;
    policy[key] = key === 'limits' && isPlainObject(value) ? { ...base.limits, ...value } : value;
  }
  const { ok, errors } = validatePolicy(policy);
  return ok ? { ok: true, errors: [], policy } : fail(errors);
}

/**
 * Read-only agent: summary and expense reads, no writes, no approvals needed.
 * @param {{agentId: string, label: string, expiresAt: string, filters?: object, limits?: object}} [options]
 */
export function readOnly(options = /** @type {any} */ ({})) {
  return finish(
    { scopes: [...READ_SCOPES], allowedTools: [...READ_TOOLS], requireApproval: [], filters: {}, limits: {} },
    options,
    TEMPLATE_KEYS,
  );
}

/**
 * Read plus append-only agent (and receipt linking, which needs approval). Edits
 * and deletes are not granted. Default limits: 20 writes/hour, 200 writes total.
 * @param {{agentId: string, label: string, expiresAt: string, filters?: object, limits?: object}} [options]
 */
export function appendOnly(options = /** @type {any} */ ({})) {
  return finish(
    {
      scopes: [...READ_SCOPES, 'write:append', 'write:receipt'],
      allowedTools: [...READ_TOOLS, 'add_expense', 'link_receipt'],
      requireApproval: [...DEFAULT_REQUIRE_APPROVAL],
      filters: {},
      limits: { ...DEFAULT_WRITE_LIMITS },
    },
    options,
    TEMPLATE_KEYS,
  );
}

/**
 * Custom builder. Starts from the safest defaults (no scopes, no tools, delete
 * and export off, write:edit and write:receipt require approval, default caps of
 * 20 writes/hour and 200 total) and applies the given fields. A `limits` option
 * overrides those caps per key.
 * Pass `undefined` for a field to keep its default.
 * @param {Record<string, unknown>} options any AgentPolicy field
 */
export function buildPolicy(options = {}) {
  return finish(
    { scopes: [], allowedTools: [], requireApproval: [...DEFAULT_REQUIRE_APPROVAL], filters: {}, limits: { ...DEFAULT_WRITE_LIMITS } },
    options,
    POLICY_KEYS,
  );
}
