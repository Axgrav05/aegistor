# @aegistor/agent-policy

Pure, zero-dependency policy engine for Aegistor agent access. It validates
per-agent policies, decides allow / deny / ask for each agent request, provides
a sliding-window rate limiter, and ships policy templates. It does no I/O, reads
no clock and stores nothing; the caller supplies `now` and write counters.

Requires Node 22. Run tests with `npm test`.

## Policy shape

```json
{
  "agentId": "budget-helper",
  "label": "Claude desktop",
  "scopes": ["read:summary", "read:expenses", "write:append"],
  "filters": { "categories": ["Groceries", "Gas"], "from": "2026-01-01", "to": "2026-12-31", "maxAmount": 500 },
  "limits": { "writesPerHour": 20, "writesTotal": 200 },
  "expiresAt": "2027-01-01T00:00:00Z",
  "requireApproval": ["write:edit", "write:delete", "export"],
  "allowedTools": ["get_budget_status", "list_expenses", "add_expense"]
}
```

- `agentId`: 1-64 chars, `[A-Za-z0-9._-]`, starts alphanumeric.
- `label`: 1-120 chars.
- `scopes`: known scopes only, no duplicates. Known: `read:summary`, `read:expenses`, `write:append`, `write:receipt`, `write:edit`, `write:delete`, `export`.
- `filters`: optional. `categories` (non-empty, unique), `from` / `to` (real `YYYY-MM-DD`, from <= to, inclusive), `maxAmount` (finite, >= 0, inclusive).
- `limits`: optional. `writesPerHour`, `writesTotal`: integers >= 0. Omitted means no cap when you validate a raw policy, but `appendOnly` and `buildPolicy` default to 20 writes/hour and 200 total (`DEFAULT_WRITE_LIMITS`) unless you override a key.
- `expiresAt`: required ISO 8601 instant with timezone.
- `requireApproval`: optional, known scopes only.
- `allowedTools`: required, known tools only.

Unknown keys anywhere (top level, `filters`, `limits`) are errors.

## API

```js
import {
  validatePolicy, evaluate, checkSlidingWindow,
  readOnly, appendOnly, buildPolicy,
  SCOPES, KNOWN_TOOLS, HARD_DENY_TOOLS, DEFAULT_REQUIRE_APPROVAL,
} from '@aegistor/agent-policy';
```

- `validatePolicy(policy)` returns `{ ok, errors[] }`.
- `evaluate(policy, request, state?)` returns `{ decision, reason, ruleId }`, where `decision` is `"allow"`, `"deny"` or `"ask"`.
  - `request`: `{ tool, scope, category?, date?, amount?, now }`. `now` is a Date, an ISO string or epoch ms. Unknown request keys are denied.
  - `state`: `{ writesThisHour, writesTotal }`, supplied by the caller. Required (non-negative integers) for `write:*` scopes.
- `checkSlidingWindow(timestamps, now, { limit, windowMs })` returns `{ allowed, count, retryAfterMs, timestamps, reason? }`. Pure: it does not mutate its input. Store the returned `timestamps` as the new history.
- `readOnly(opts)`, `appendOnly(opts)` return `{ ok, errors, policy }`.
- `buildPolicy(opts)` is the custom builder. It returns `{ ok, errors, policy }`.
- `SCOPES`, `KNOWN_TOOLS`, `HARD_DENY_TOOLS` and `DEFAULT_REQUIRE_APPROVAL` are exported as frozen arrays.

## Evaluation order

The first failing check denies. Approval is returned only after all other checks pass.

1. `hard-deny`: tool is `manage_keys`, `enroll_device`, `change_policy`, `restore_history` or `disable_audit`. Unconditional, checked before anything else.
2. `policy-invalid`: the policy fails `validatePolicy`.
3. `request-invalid`: not a plain object, unknown key, missing tool, unknown scope, or bad `now`.
4. `expired`: `now >= expiresAt`. Expiry is exact to the millisecond.
5. `tool-not-allowed`, then `scope-not-granted`.
6. `category-filter`, `date-filter`, `amount-filter`. A filter that is set but whose field is missing from the request denies.
7. `state-invalid`, `writes-total-limit`, `writes-hour-limit` (write scopes only).
8. `approval-required` (`ask`) if the scope is in `requireApproval`.
9. `allow`.

## Examples

```js
const r = appendOnly({ agentId: 'helper', label: 'Helper', expiresAt: '2027-01-01T00:00:00Z' });
if (!r.ok) throw new Error(r.errors.join('; '));

evaluate(r.policy,
  { tool: 'add_expense', scope: 'write:append', category: 'Gas', date: '2026-03-01', amount: 42, now: new Date() },
  { writesThisHour: 3, writesTotal: 40 });
// -> { decision: 'allow', reason: 'within policy', ruleId: 'allow' }

evaluate(r.policy,
  { tool: 'add_expense', scope: 'write:append', now: new Date() },
  { writesThisHour: 20, writesTotal: 40 });
// -> deny, ruleId 'writes-hour-limit'

// Rate limiting: 2 events per 60 s
let history = [];
const check = checkSlidingWindow(history, Date.now(), { limit: 2, windowMs: 60_000 });
if (check.allowed) history = check.timestamps;
```

## Templates

- `readOnly`: scopes `read:summary`, `read:expenses`; tools `get_budget_status`, `list_expenses`; no approvals; no limits.
- `appendOnly`: adds `write:append` and `write:receipt` with the `add_expense` and `link_receipt` tools; `write:edit` and `write:receipt` require approval; limits 20 writes/hour and 200 total unless overridden.
- `buildPolicy`: starts with no scopes and no tools, delete and export off, `write:edit` and `write:receipt` requiring approval, and the default write caps (20/hour, 200 total). Options may override any policy field. Pass `undefined` to keep a default.

Templates accept only `agentId`, `label`, `expiresAt`, `filters` and `limits`. They reject attempts to set `scopes` or `allowedTools`. Each call returns fresh objects.

## Limits and gaps

- No I/O, no clock, no persistence. The caller must store counters and rate-limit history, and must supply a trustworthy `now`.
- Filters are strict: if a `categories`, date or `maxAmount` filter is set, a request without that field is denied, even for summary reads.
- `requireApproval` is scope-based. It does not gate individual tools.
- `TOOL_SCOPE` maps each tool to its single required scope. `evaluate` denies (`scope-mismatch`) any request whose scope is not the tool's scope, so a caller passing the wrong scope cannot reach another tool.
- Raw policies that omit `limits` have no write cap; templates and `buildPolicy` apply the defaults above.
- Scope and tool are not cross-checked (e.g. `add_expense` with `read:expenses` is not rejected). The caller must send consistent pairs.
- Approval (`ask`) is advisory: this package does not notify or wait for a human.
