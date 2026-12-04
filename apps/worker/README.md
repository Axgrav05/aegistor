# @aegistor/worker

Ciphertext-only storage backend (Cloudflare module Worker). It never sees keys or plaintext
and never parses or renders stored content. Zero dependencies, Node 22 for tests.

License: Apache-2.0 (see LICENSING.md).

## Run tests
`npm test` (runs `node --test "test/*.test.js"`; Node 22 does not accept a bare directory argument).
Tests call the handler directly; no server or network.

## API (all under /v1, JSON errors `{error:{code,message}}`)
| Route | Notes |
|---|---|
| `GET /v1/state` | Opaque envelope `{v,alg,iv,ct}`; `ETag: "<rev>"` |
| `PUT /v1/state` | `If-Match: "<rev>"` required (`"0"` to create). 428 missing, 400 malformed, 409 stale (body: `rev` only), 413 too large, 422 bad envelope |
| `GET /v1/history` | Last N (default 50) revisions: rev, size, timestamp only |
| `PUT/GET/DELETE /v1/files/<id>` | Opaque blob, id `^[A-Za-z0-9_-]{16,64}$` matched on the raw segment, served as `application/octet-stream` + `attachment` |
| `GET /v1/devices` | id, label, wrapped-DEK blob (opaque) |
| `PUT/DELETE /v1/devices/<id>` | Register `{label, wrapped}`; DELETE revokes (writes a revocation marker, tokens stop verifying, id cannot be reused) |
| `POST /v1/pair` | `admin` token. Body (optional) `{scope:'ro'\|'rw' (default rw), ttlSeconds: 30-3600 (default 600), role:'user'\|'agent'}`. 201 `{code, expires, ttlSeconds, scope, role}`; the code is shown ONCE. 422 bad body (`admin` can never be minted), 429 when 100 codes are pending |
| `POST /v1/pair/redeem` | Unauthenticated. Body `{code}`. 200 `{token, device, scope, role, expires}` exactly once; unknown, malformed, expired or used codes ALL return the same 401 `invalid_code` (no oracle) |

Scopes: `ro` (reads), `rw` (+state/files writes), `admin` (+device management).

## Auth
`verifyToken(request, env, {storage, now})` is injectable via `createHandler({verifyToken})`.
Default: `Bearer <b64url(payload)>.<b64url(HMAC-SHA256)>`, payload `{sub, exp, scope, aud, iss, kid}`, secret `TOKEN_SECRET`
(>= 32 chars, set with `wrangler secret put`). WebCrypto verify (constant time), expiry required,
lifetime capped at 24h server-side, revocation list checked. Mint tokens out of band with `signToken`
(installer/CLI). First `admin` token bootstraps the first device.
WebAuthn verification is FUTURE WORK: `src/webauthn.js` is a fail-closed stub.

## One-time pairing (replaces pasting a raw token)
`POST /v1/pair` (admin) makes a 256-bit code (base64url). Only `SHA-256(code)` is stored (`pair/<hash>`, with expiry, scope, role and a
pre-allocated device id); the code is never stored, logged or audited. `POST /v1/pair/redeem` claims it atomically (replay-store `claim`
semantics via `checkAndStore`, PLUS a revision-conditional delete of the record, so it holds on D1 and memory; on KV, whose delete is not
atomic, only the per-isolate replay claim protects you: use D1) and mints a 23 h token (capped by `MAX_TOKEN_LIFETIME_SECONDS`, signed
with `TOKEN_MINT_KID` or else the LAST kid in `TOKEN_SECRETS`, aud/iss from env). The token is minted before the claim, so a
misconfiguration (500) does not burn the code. Redeem goes through the `rateLimit` hook (route `/v1/pair/redeem`) and the normal CORS
check, ignores bearer/signature headers, and is an `auth` op for anomaly events. Pairing grants API access ONLY: it carries no key
material, so a paired device still needs the recovery key, passphrase or passkey to read anything.

### Rate limiting redeem
The default export wires `defaultRateLimit`: if a Workers Rate Limiting binding `REDEEM_LIMITER` exists, `POST /v1/pair/redeem` is limited per
client IP (429 + `Retry-After: 60`); otherwise nothing is throttled. A limiter error fails open. See the snippet in `wrangler.toml.example`, or
use a dashboard rate limiting rule on that path. Tested only with a fake binding, never against Cloudflare. Custom handlers pass `rateLimit(info, env)`.

## Hardening
Deny-by-default CORS (`ALLOWED_ORIGINS`, exact match, `*` ignored; browser origins not listed get 403),
HSTS, nosniff, no-store, no-referrer, CSP `default-src 'none'`, per-route method allow-lists (405 + Allow),
streamed body caps (`MAX_STATE_BYTES` 5 MiB, `MAX_FILE_BYTES` 10 MiB, devices 16 KiB), generic errors.
Hooks: `rateLimit({ip, route, method}, env) -> {allowed, retryAfter?}` (runs before auth) and
`audit({ts, device, route, method, status, bytes})` (route is the template, never ids or bodies).

## Storage
Interface in `src/storage.js` (`get/put/delete/list`, revision CAS via `expectedRev`, plus atomic-where-possible
`putDevice` / `revokeDevice`). `createHandler` accepts any adapter (or a raw D1 / KV binding): default is
`env.AEGISTOR_D1` if bound, else `env.AEGISTOR_KV`.
- `src/d1-adapter.js` (PRODUCTION): CAS is one atomic `UPDATE ... WHERE key = ? AND rev = ?` (checks `meta.changes`);
  `putDevice` checks the revoked marker inside its single INSERT; `revokeDevice` is one `batch` transaction.
  Apply `D1_SCHEMA` once. Tested against a fake D1 backed by real SQLite (`test/helpers-d1.js`), not real D1.
- `src/kv-adapter.js`: **NOT SAFE FOR CONCURRENT WRITERS** (no CAS, eventually consistent; two PUTs with the same
  If-Match can both succeed; revocation reads can be stale). Dev / single-writer only (`concurrencySafe === false`).
- In-memory: tests and local dev.
Production revocation state belongs in D1 or a Durable Object. Client-side AAD-bound revisions remain the rollback defence.
A history write that fails after retries returns 503 `history_write_failed` (state is already committed; body carries `rev`).

## Files, devices, tokens
- Files: optional `If-Match` on PUT/DELETE (`"0"` = must not exist; 409 on mismatch, 400 malformed;
  `REQUIRE_FILE_IF_MATCH=1` makes it mandatory, 428). Quotas `MAX_FILES` (10000), `MAX_TOTAL_FILE_BYTES` (1 GiB) -> 413
  `quota_exceeded` (check is list-then-write, not atomic on KV).
- `GET /v1/devices`: `admin` gets all; `ro`/`rw` get only their own entry.
- Tokens carry `aud`, `iss`, `kid`; `TOKEN_AUD` / `TOKEN_ISS` (default `aegistor`) must match. `TOKEN_SECRETS` (JSON map kid ->
  secret) enables rotation; `TOKEN_SECRET` is kid `default`. `signToken` defaults to a 15 min lifetime; verifier caps at 24 h
  (`MAX_TOKEN_LIFETIME_SECONDS` can lower it). base64url is strict/canonical.

## Static web app (same origin)
`[assets] directory = "../web/dist", binding = "ASSETS"` (see wrangler.toml.example). Non-/v1 GET/HEAD are served from
`env.ASSETS` (src/static.js) with CSP (`connect-src 'self'`, `frame-ancestors 'none'`), nosniff, no-referrer, X-Frame-Options DENY,
COOP same-origin, Permissions-Policy (publickey-credentials-get/create self), HSTS; `Cache-Control: no-cache` for `/`, index.html, sw.js, manifest.
`/v1` (any case or percent-encoded spelling) always stays with the API. Non-GET/HEAD off /v1 is 405; missing binding is 404;
paths with `..`, `\`, NUL or bad encodings are 404 and never reach assets. Tested only with a fake ASSETS binding, not on real Workers
(note: real assets may apply `html_handling`/redirects and its own headers; Worker headers override on the way out).

## Known gaps
No receipts R2 adapter (KV 25 MiB value limit applies), no per-user multi-tenancy (one state per deployment),
no history restore endpoint, no padding of blobs. (Step-up WebAuthn verification exists; see below. WebAuthn is NOT used to log in or to unlock data.) See `wrangler.toml.example`.

## Declared agents (signed requests)
- Requests with Signature headers must verify (401 otherwise) and still need a bearer token for scope.
- Signed PUT/POST/PATCH must cover a sha-256 `Content-Digest` that matches the body bytes (`requireContentDigest`).
- Keys come from `opts.resolveKey` or env `AGENT_KEYS` (JSON allowlist with required `expires`); unset fails closed.
- `PUBLIC_URL` overrides the base used for `@target-uri` verification behind a proxy.
- Replay cache: `opts.replayCache`, else D1-backed (`src/replay-store.js`, atomic `claim(key, ttlSeconds)`) when `AEGISTOR_D1` is bound, else per-isolate memory. Re-apply `D1_SCHEMA` to create the `replay` table.
- Token claim `role: "user"` marks the human's device token; the default `isUser` classifies only unsigned requests with such a token as `user`. Absent or other role = agent.
- Config details: `wrangler.toml.example`. Tested D1 behaviour is against the SQLite-backed fake only.

## Human-only step-up (locked decision 1)
Sensitive actions need a 5 minute `stepup` token minted from a fresh WebAuthn assertion (UP and UV flags required), verified here
against an enrolled public key. Agents can never obtain it. Code: `src/stepup.js`; declarations: `ROUTE_STEPUP` in
`packages/anomaly-engine/src/operations.js`.
- `POST /v1/stepup/credential` (admin, human) `{credentialId, publicKey}` base64url; publicKey is SPKI DER, ES256 P-256 only (91 bytes, must round-trip
  canonically). Stored as `stepup/cred/<sha256 of id>` with signCount and created. Max 10. `GET /v1/stepup/credential` lists ids;
  `DELETE /v1/stepup/credential/:id`. The FIRST enrollment needs no step-up (trust on first use); later enrollment/removal needs `key_change`.
- `POST /v1/stepup/challenge` (human, any scope) `{action}` -> 32 random bytes, 2 min, bound to the bearer's device and the action, stored hash-only
  (`stepup/chal/<sha256>`), claimed exactly once (replay claim AND revision-conditional delete; use D1, KV is not atomic).
- `POST /v1/stepup/verify` (human) `{credentialId, clientDataJSON, authenticatorData, signature}`: checks `webauthn.get`, challenge, origin, rpIdHash,
  UP+UV, no AT flag, no cross-origin, ES256 signature over `authData || SHA-256(clientData)` (DER converted for WebCrypto), signCount strictly increasing when
  either side is nonzero (CAS write). A failure burns the challenge. Every failure is one generic 401 `stepup_failed`; the audit event gets a
  non-secret `reason` code only. Success returns `{token, action, scope, expires}`: `role:"user"`, `stepup:true`, `act`, scope = the bearer's, exp now+300.
- Expected origin and RP ID: the worker's own (`PUBLIC_URL` or request origin; RP ID = its host). If the web app is on another origin set
  `STEPUP_ORIGIN` (exact origin) and optionally `STEPUP_RP_ID` (the origin host or a parent domain). Misconfiguration returns 500, never open.
- Enforcement: a route declared sensitive requires (a) an unsigned request, (b) bearer `role:"user"`, (c) `X-Stepup-Token` whose `act` equals the route's
  action, `sub` equals the bearer's device, scope is not above the bearer's, unexpired. Else 403 `stepup_required` with `{stepup:{action,hint}}`.
  Step-up management routes answer 403 `human_required` to anything that is not a human session; `opts.isUser` cannot widen this.
  A step-up token is rejected as a bearer (401). Routes: DELETE files (`delete`), PUT/DELETE devices (`key_change`), credential add/remove after the first
  (`key_change`). There is no export route (export is client side; MCP `export_all` and `delete_expense` are declared in `TOOL_STEPUP`) and no agent
  permission route yet (`agent_permission` is reserved: AGENT_KEYS is a static secret in v1). `POST /v1/pair` is declared not required (max rw, never admin).
- A parity test fails if any route lacks a `ROUTE_STEPUP` entry, so new routes cannot ship undeclared; an undeclared route also fails closed at runtime.
- Step-up tokens are reusable for the same action until they expire (5 min), not single use.
- Tested only with SYNTHETIC assertions (a P-256 key pair built in the tests). Not tested with real authenticators or browsers. Existing admin tokens
  that lack `role:"user"` can no longer reach delete/key routes: mint admin tokens with `role:"user"` for the human's device.

### Step-up trust on first use and roles
- The FIRST credential enrollment needs no step-up token but DOES need an admin-scope bearer with `role:"user"` on an unsigned request. Until a credential
  exists, anyone holding such a token (the installer prints one, valid 23 h) can enroll their own key: enroll your passkey immediately after install. After the first
  credential, enrollment and removal need a `key_change` step-up token. Losing the only passkey means operator-side recovery (clear `stepup/cred/*` in D1).
- `role:"user"` is only ever issued to a human: the installer's tokens, and pairing redemptions whose code was created by a human session. `POST /v1/pair` with
  `role:"user"` (the default) from an agent bearer or signed request is 403 `human_required`; agents may only create `role:"agent"` pairings. Paired `role:"user"`
  devices are `rw` at most (never admin), may request step-up challenges, and cannot enroll credentials.

### Sealed inbox (`/v1/inbox`)

`POST /v1/inbox` (a signed, declared agent; bearer scope `ro` is enough) appends one sealed proposal (ciphertext only; the
server cannot read or forge it). `GET /v1/inbox` and `DELETE /v1/inbox/:id` are for the signed-in human session (scope `rw`).
Quotas: `MAX_INBOX_PER_AGENT` (default 50), `MAX_INBOX_TOTAL` (500). See `packages/inbox`. Note: a revoked agent can still
post here until `AGENT_KEYS` is redeployed; the app ignores its proposals at ingest.

### Request-bound step-up (`bind`, `POST /v1/stepup/consume`)

`POST /v1/stepup/challenge` also accepts `{action, bind}` where `bind` is 64 lowercase hex (the SHA-256 request digest of the
thing being confirmed, e.g. the MCP bridge's `requestDigest`). The token minted by `/v1/stepup/verify` then carries `bind` and
a random `jti`, and is **only** usable at `POST /v1/stepup/consume` (`{action, bind}` plus the `X-Stepup-Token` header), which
checks action, digest, device and expiry and burns the token (single use). A bound token is refused on every ordinary
protected route and as a bearer token, and an unbound token cannot be consumed. Human sessions only. Every failure is the same
generic 401. Tested with synthetic assertions only; not verified with a real authenticator.
