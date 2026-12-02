// SPDX-License-Identifier: Apache-2.0
/**
 * Policy evaluation. Checks run in a fixed order; the first failing check denies.
 * Human approval ("ask") is returned only after every other check passes.
 */
import {
  HARD_DENY_TOOLS,
  SCOPES,
  TOOL_SCOPE,
  WRITE_SCOPES,
  validatePolicy,
  parseInstant,
  isPlainObject,
  isCount,
  isRealDate,
} from './validate.js';

const REQUEST_KEYS = Object.freeze(['tool', 'scope', 'category', 'date', 'amount', 'now']);

/**
 * @typedef {object} EvalRequest
 * @property {string} tool
 * @property {string} scope
 * @property {string} [category]
 * @property {string} [date] YYYY-MM-DD
 * @property {number} [amount]
 * @property {Date|string|number} now
 */

/**
 * @typedef {object} EvalState
 * @property {number} writesThisHour
 * @property {number} writesTotal
 */

/**
 * @typedef {object} Decision
 * @property {'allow'|'deny'|'ask'} decision
 * @property {string} reason
 * @property {string} ruleId
 */

const deny = (ruleId, reason) => ({ decision: 'deny', reason, ruleId });

/**
 * Evaluates one agent request against a policy.
 * @param {unknown} policy
 * @param {EvalRequest} request
 * @param {EvalState} [state] write counters supplied by the caller; required for write scopes
 * @returns {Decision}
 */
export function evaluate(policy, request, state) {
  if (request && typeof request === 'object' && HARD_DENY_TOOLS.includes(request.tool)) {
    return deny('hard-deny', `${request.tool} is never available to agents`);
  }
  const check = validatePolicy(policy);
  if (!check.ok) return deny('policy-invalid', `invalid policy: ${check.errors.join('; ')}`);
  // Narrowed to a validated policy from here on.
  const p = /** @type {Record<string, any>} */ (policy);

  if (!isPlainObject(request)) return deny('request-invalid', 'request must be a plain object');
  const unknownKey = Object.keys(request).find((k) => !REQUEST_KEYS.includes(k));
  if (unknownKey !== undefined) return deny('request-invalid', `unknown request key: ${unknownKey}`);
  if (typeof request.tool !== 'string' || request.tool === '') {
    return deny('request-invalid', 'tool is required');
  }
  if (!SCOPES.includes(/** @type {string} */ (request.scope))) {
    return deny('request-invalid', 'scope is missing or unknown');
  }
  if (!Object.hasOwn(TOOL_SCOPE, request.tool) || TOOL_SCOPE[request.tool] !== request.scope) {
    return deny('scope-mismatch', `tool ${request.tool} cannot be used with scope ${request.scope}`);
  }
  const nowMs = parseInstant(request.now);
  if (nowMs === null) return deny('request-invalid', 'now must be a valid instant');

  if (nowMs >= /** @type {number} */ (parseInstant(p.expiresAt))) {
    return deny('expired', 'policy has expired');
  }
  if (!p.allowedTools.includes(request.tool)) {
    return deny('tool-not-allowed', `tool ${request.tool} is not allowed by this policy`);
  }
  if (!p.scopes.includes(request.scope)) {
    return deny('scope-not-granted', `scope ${request.scope} is not granted`);
  }

  const f = p.filters ?? {};
  if (
    f.categories !== undefined &&
    !(typeof request.category === 'string' && f.categories.includes(request.category))
  ) {
    return deny('category-filter', 'category is missing or outside the policy filter');
  }
  if (f.from !== undefined || f.to !== undefined) {
    if (!isRealDate(request.date)) return deny('date-filter', 'date is missing or invalid (YYYY-MM-DD)');
    if (f.from !== undefined && request.date < f.from) {
      return deny('date-filter', 'date is before the policy window');
    }
    if (f.to !== undefined && request.date > f.to) {
      return deny('date-filter', 'date is after the policy window');
    }
  }
  if (f.maxAmount !== undefined) {
    if (typeof request.amount !== 'number' || !Number.isFinite(request.amount) || request.amount < 0) {
      return deny('amount-filter', 'amount is missing or invalid');
    }
    if (request.amount > f.maxAmount) return deny('amount-filter', 'amount exceeds the policy maximum');
  }

  if (WRITE_SCOPES.includes(request.scope)) {
    if (!isPlainObject(state) || !isCount(state.writesThisHour) || !isCount(state.writesTotal)) {
      return deny('state-invalid', 'write counters (writesThisHour, writesTotal) are required');
    }
    const lim = p.limits ?? {};
    if (lim.writesTotal !== undefined && state.writesTotal >= lim.writesTotal) {
      return deny('writes-total-limit', 'total write limit reached');
    }
    if (lim.writesPerHour !== undefined && state.writesThisHour >= lim.writesPerHour) {
      return deny('writes-hour-limit', 'hourly write limit reached');
    }
  }

  if ((p.requireApproval ?? []).includes(request.scope)) {
    return { decision: 'ask', reason: `${request.scope} requires human approval`, ruleId: 'approval-required' };
  }
  return { decision: 'allow', reason: 'within policy', ruleId: 'allow' };
}
