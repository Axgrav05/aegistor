# @aegistor/mcp-bridge

Local MCP server over stdio that sits between an agent and the expense store. Every tool call goes through an injected policy first, writes are append-only and idempotent, and every call is recorded in a hash-chained audit log. Zero dependencies, Node 22, ES modules.

License: Apache-2.0. Run tests: `npm test`.

## MCP protocol: what is implemented

Revision `2025-06-18`, newline-delimited JSON-RPC 2.0 on stdin/stdout (one message per line, no embedded newlines).

- `initialize` (always answers `2025-06-18`; capabilities `{tools:{listChanged:false}}`; `instructions` explain untrusted data)
- `notifications/initialized` (and any other notification: accepted, never answered)
- `tools/list`, `tools/call` (results carry `content` text plus `structuredContent`, and `isError`)
- `ping`
- Unknown methods: `-32601`. Bad JSON: `-32700`. Batches/invalid envelopes/oversized lines: `-32600`. Unknown tool or schema violation: `-32602`. `tools/*` before `initialize`: `-32002`.

Not implemented: resources, prompts, logging, sampling, pagination of `tools/list`, cancellation, progress, `listChanged` notifications, version negotiation beyond a single revision, JSON-RPC batches (removed in this revision), HTTP transport.

**This is a hand-written subset. It has not been validated against any official MCP conformance suite or SDK client.**

## Tools

`get_budget_status`, `list_expenses`, `add_expense`, `update_expense`, `delete_expense`, `export_all`, `link_receipt`. Inputs are strict JSON Schemas (`additionalProperties:false`). Write tools require an `idempotency_key`. Amounts are integer cents. Key management, policy, history and audit tools do not exist and cannot be called.

## Injected interfaces

- `policy.evaluate({tool, scope, category, date, amount, now, agentId}) -> {decision:"allow"|"deny"|"ask", reason}` (may be async). A throw or malformed answer is treated as deny. Also evaluated per row for list/summary/export; rows not allowed are withheld (count reported as `withheld_by_policy`).
- `store`: `list(filter)`, `get(id)`, `add(expense)`, `update(id, patch)`, `delete(id)`.
- `approve(request) -> Promise<boolean | {approved}>` for `ask`. Missing hook, rejection, error, or timeout (`approveTimeoutMs`, default 30 s) means deny.
- `stepup(request) -> Promise<{verified: true, action, nonce, requestDigest}>` for the human-only tools `delete_expense` (action `delete`) and `export_all` (action `export`), as declared by `TOOL_STEPUP` in the anomaly-engine. The answer MUST echo the request's `action`, `nonce` and `requestDigest`: a bare `true`, `{verified:true}` alone, or a partial echo is refused. Missing hook, refusal, error, timeout, or a wrong echo means deny (`STEPUP_REQUIRED`). Both hooks receive `display` (`{title, lines, requestId}`), prompt text with hidden and direction-changing characters made visible (see `visible`, `renderRequest`); show that, as plain text. Each request carries a fresh nonce and is single use. The host must obtain a fresh user-verified WebAuthn gesture and verify it itself; the bridge never sees a token, and an agent cannot supply one (tool arguments are strict, so smuggled `stepup`/`token` fields are rejected).
- **What the hooks receive and must do.** `approve` and `stepup` get a deep-frozen COPY of the arguments, and the bridge refuses to execute (`ARGS_CHANGED`) if the real arguments differ from what was approved. The hook is host code and is trusted, but it should still: show the human the tool, the action and the arguments; render agent-supplied text (merchant, notes) as plain text with control and direction-changing characters made visible, because it reaches the prompt before any validation; and answer only for the request it was given (echo `nonce`/`requestDigest`). A hook that approves everything approves everything; the strict echo only proves the hook saw the request, not that a human did. For a server-verified, request-bound human confirmation use `stepupHookFromApp` from `apps/web/src/bridge-adapters.js` (the Worker mints a token bound to this request's `requestDigest` and consumes it once).
- `rateLimit.check({agentId, tool}) -> {allowed, reason}` (`createRateLimiter` provided).
- `auditWriter(line)` optional sink (e.g. file append).

`createFakeStore`, `createFakePolicy`, `createRateLimiter` are test doubles with synthetic data.

## Enforcement order

policy -> schema validation -> idempotent replay -> rate limit -> approval (if ask) -> step-up (delete/export) -> policy re-check -> audit intent -> execute. `add_expense` refuses existing ids. Replays with the same key and args return the original result (`_meta.replayed`) without re-asking or re-executing; same key with different args is refused. Lists are paginated (`limit` max 100, opaque `cursor`) and shrunk to `maxResultBytes`; input lines over `maxLineBytes` (1 MiB) are discarded unbuffered.

## Audit log

Entries: `seq, ts, prevHash, agentId, tool, decision, argsDigest, status, hash`. Only a SHA-256 digest of the arguments is stored, never raw values (low-entropy fields could be guessed from a digest; pass a `salt` to `createAuditLog` if needed). `verifyAuditChain(entries, {expectedHead})` detects edits, reordering and mid-chain removal. Tail truncation is detectable only against an externally stored head hash.

## Prompt-injection hygiene

Free text from stored data (category, merchant, notes, receipt ref, OCR text) is always returned as `{"untrusted_data": "..."}`, never as a bare string. The bridge never parses data content as commands; only the JSON-RPC caller can trigger tools, and approval comes only from the host hook. Wrapping does not stop a model from being misled by the text; it marks the boundary.

## Known gaps

No auth between process and agent (one agent per stdio process, identity set by the host); in-memory idempotency and rate state; no real store or policy integration; step-up is enforced here but verified by an injected host hook (no WebAuthn verification is wired into this package); the "more than 5 expenses dropped" guard is not implemented.

## Integration with @aegistor/agent-policy

- The bridge calls `policy.evaluate({tool, scope, category?, date?, amount?, now}, state)`. It never sends `agentId` (audit only). `state` = `{writesThisHour, writesTotal}` from bridge-owned per-agent counters (in memory; pass `writeCounters: {get, record}` to persist them). Wire it as `evaluate: (req, state) => evaluate(policy, req, state)`.
- `update_expense` is checked on both the stored row and the post-patch row; both must allow.
- Approvals: every approval request carries a one-time `nonce` and `requestDigest`; approvals are single use. Policy (and expiry) is re-evaluated after the wait. Human prompts are rate limited (`approvalRateLimit`, default 10/min; denied and invalid calls count).
- Audit: an `intent` entry is written before every write/export; if the sink throws the action is refused (`AUDIT_UNAVAILABLE`). `hmacKey` keys the chain; anchor `audit.head()` externally.
- Results: `some_withheld` boolean (count only with `exposeWithheldCount: true`); free-text fields capped at `maxFieldChars`.
- Idempotency errors: `IDEMPOTENCY_KEY_REUSED`, `IDEMPOTENCY_EXPIRED` (evicted key), `IDEMPOTENCY_STORE_FULL`. Keys are per agent and bound to tool+args.
- Read tools: a call-level filter denial (no row yet) falls through to per-row checks.
