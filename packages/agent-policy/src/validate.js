// SPDX-License-Identifier: Apache-2.0
/**
 * Policy schema, constants and validation. Fail closed: unknown keys,
 * scopes, tools or malformed values are errors.
 */

/**
 * @typedef {object} AgentPolicy
 * @property {string} agentId
 * @property {string} label
 * @property {string[]} scopes
 * @property {{categories?: string[], from?: string, to?: string, maxAmount?: number}} [filters]
 * @property {{writesPerHour?: number, writesTotal?: number}} [limits]
 * @property {string} expiresAt ISO 8601 instant with timezone
 * @property {string[]} [requireApproval] scopes that need human approval
 * @property {string[]} allowedTools
 */

export const SCOPES = Object.freeze([
  'read:summary',
  'read:expenses',
  'write:append',
  'write:receipt',
  'write:edit',
  'write:delete',
  'export',
]);

export const WRITE_SCOPES = Object.freeze(['write:append', 'write:receipt', 'write:edit', 'write:delete']);

export const KNOWN_TOOLS = Object.freeze([
  'get_budget_status',
  'list_expenses',
  'add_expense',
  'link_receipt',
  'update_expense',
  'delete_expense',
  'export_all',
]);

/** The one scope each tool requires. evaluate() denies any request whose scope differs. */
export const TOOL_SCOPE = Object.freeze({
  get_budget_status: 'read:summary',
  list_expenses: 'read:expenses',
  add_expense: 'write:append',
  link_receipt: 'write:receipt',
  update_expense: 'write:edit',
  delete_expense: 'write:delete',
  export_all: 'export',
});

/** Tools that no policy may ever enable. */
export const HARD_DENY_TOOLS = Object.freeze([
  'manage_keys',
  'enroll_device',
  'change_policy',
  'restore_history',
  'disable_audit',
]);

export const POLICY_KEYS = Object.freeze([
  'agentId',
  'label',
  'scopes',
  'filters',
  'limits',
  'expiresAt',
  'requireApproval',
  'allowedTools',
]);

const REQUIRED_KEYS = ['agentId', 'label', 'scopes', 'expiresAt', 'allowedTools'];
const FILTER_KEYS = ['categories', 'from', 'to', 'maxAmount'];
const LIMIT_KEYS = ['writesPerHour', 'writesTotal'];
const AGENT_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
const INSTANT_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?(Z|[+-]\d{2}:\d{2})$/;

/**
 * @param {unknown} v
 * @returns {boolean} true only for plain objects (not arrays, Dates, class instances)
 */
export function isPlainObject(v) {
  if (v === null || typeof v !== 'object' || Array.isArray(v)) return false;
  const proto = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
}

/** @param {unknown} v @returns {boolean} non-negative safe integer */
export function isCount(v) {
  return Number.isSafeInteger(v) && v >= 0;
}

/** @param {unknown} s @returns {boolean} real calendar date in YYYY-MM-DD form */
export function isRealDate(s) {
  if (typeof s !== 'string' || !DATE_RE.test(s)) return false;
  const d = new Date(`${s}T00:00:00Z`);
  return !Number.isNaN(d.getTime()) && d.toISOString().slice(0, 10) === s;
}

/**
 * Converts a Date, ISO 8601 string with timezone, or epoch ms number to epoch ms.
 * @param {unknown} v
 * @returns {number|null} epoch ms, or null when not a valid instant
 */
export function parseInstant(v) {
  if (v instanceof Date) return Number.isNaN(v.getTime()) ? null : v.getTime();
  if (typeof v === 'number') return Number.isFinite(v) ? v : null;
  if (typeof v === 'string' && INSTANT_RE.test(v) && isRealDate(v.slice(0, 10))) {
    // Date.parse rolls over impossible days (e.g. Feb 30), so the date part is checked first.
    const ms = Date.parse(v);
    return Number.isNaN(ms) ? null : ms;
  }
  return null;
}

function checkKeys(obj, allowed, name, errors) {
  for (const key of Object.keys(obj)) {
    if (!allowed.includes(key)) errors.push(`unknown ${name} key: ${key}`);
  }
}

function checkList(value, name, errors, { known = null, required = false, nonEmpty = false } = {}) {
  if (value === undefined) {
    if (required) errors.push(`${name} is required`);
    return;
  }
  if (!Array.isArray(value)) {
    errors.push(`${name} must be an array`);
    return;
  }
  if (nonEmpty && value.length === 0) errors.push(`${name} must not be empty; omit it instead`);
  const seen = new Set();
  for (const item of value) {
    if (typeof item !== 'string' || item.length === 0) {
      errors.push(`${name} entries must be non-empty strings`);
      continue;
    }
    if (known && !known.includes(item)) errors.push(`unknown ${name} entry: ${item}`);
    if (seen.has(item)) errors.push(`duplicate ${name} entry: ${item}`);
    seen.add(item);
  }
}

/**
 * Validates an agent policy object.
 * @param {unknown} policy
 * @returns {{ok: boolean, errors: string[]}}
 */
export function validatePolicy(policy) {
  if (!isPlainObject(policy)) return { ok: false, errors: ['policy must be a plain object'] };
  const errors = [];
  checkKeys(policy, POLICY_KEYS, 'policy', errors);
  for (const key of REQUIRED_KEYS) {
    if (policy[key] === undefined) errors.push(`${key} is required`);
  }
  if (
    policy.agentId !== undefined &&
    (typeof policy.agentId !== 'string' || !AGENT_ID_RE.test(policy.agentId))
  ) {
    errors.push('agentId must match [A-Za-z0-9][A-Za-z0-9._-]{0,63}');
  }
  if (
    policy.label !== undefined &&
    (typeof policy.label !== 'string' || policy.label.trim() === '' || policy.label.length > 120)
  ) {
    errors.push('label must be a non-empty string of at most 120 characters');
  }
  checkList(policy.scopes, 'scopes', errors, { known: SCOPES, required: true });
  checkList(policy.allowedTools, 'allowedTools', errors, { known: KNOWN_TOOLS, required: true });
  checkList(policy.requireApproval, 'requireApproval', errors, { known: SCOPES });
  if (
    policy.expiresAt !== undefined &&
    (typeof policy.expiresAt !== 'string' || parseInstant(policy.expiresAt) === null)
  ) {
    errors.push('expiresAt must be an ISO 8601 instant with timezone');
  }
  if (policy.filters !== undefined) {
    const f = policy.filters;
    if (!isPlainObject(f)) {
      errors.push('filters must be an object');
    } else {
      checkKeys(f, FILTER_KEYS, 'filters', errors);
      checkList(f.categories, 'filters.categories', errors, { nonEmpty: true });
      if (f.from !== undefined && !isRealDate(f.from)) errors.push('filters.from must be a real YYYY-MM-DD date');
      if (f.to !== undefined && !isRealDate(f.to)) errors.push('filters.to must be a real YYYY-MM-DD date');
      if (isRealDate(f.from) && isRealDate(f.to) && f.from > f.to) {
        errors.push('filters.from must not be after filters.to');
      }
      if (
        f.maxAmount !== undefined &&
        (typeof f.maxAmount !== 'number' || !Number.isFinite(f.maxAmount) || f.maxAmount < 0)
      ) {
        errors.push('filters.maxAmount must be a finite number >= 0');
      }
    }
  }
  if (policy.limits !== undefined) {
    const l = policy.limits;
    if (!isPlainObject(l)) {
      errors.push('limits must be an object');
    } else {
      checkKeys(l, LIMIT_KEYS, 'limits', errors);
      for (const key of LIMIT_KEYS) {
        if (l[key] !== undefined && !isCount(l[key])) {
          errors.push(`limits.${key} must be an integer >= 0`);
        }
      }
    }
  }
  return { ok: errors.length === 0, errors };
}
