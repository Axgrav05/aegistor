// SPDX-License-Identifier: Apache-2.0
/** Public API for @aegistor/agent-policy. */
export {
  SCOPES,
  WRITE_SCOPES,
  TOOL_SCOPE,
  KNOWN_TOOLS,
  HARD_DENY_TOOLS,
  POLICY_KEYS,
  validatePolicy,
  parseInstant,
} from './validate.js';
export { evaluate } from './evaluate.js';
export { checkSlidingWindow } from './rate-limit.js';
export { readOnly, appendOnly, buildPolicy, DEFAULT_REQUIRE_APPROVAL, DEFAULT_WRITE_LIMITS, READ_TOOLS } from './templates.js';
