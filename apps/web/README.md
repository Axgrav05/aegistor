# web

Static, dependency-free browser app skeleton for Aegistor. ES modules under `src/` import the repo packages by relative path.

Status: skeleton. Logic modules are tested in Node with mocked browser APIs; the DOM glue (`src/main.js`) and real WebAuthn/fetch behavior have NOT been verified in a browser.

- `src/vault.js`: onboarding (DEK, recovery key shown once and re-entered before anything is persisted, optional passphrase, optional passkey) and unlock (passkey PRF, recovery key, passphrase).
- `src/expenses.js`: pure add/edit/list/merge over one encrypted JSON state blob.
- `src/sync.js`: encrypted store over sync-client with the rev-bound opener; fetch transport for the worker, local transport, trust memory.
- `src/receipt-flow.js`: parse proposes; saving needs an explicit user-entered total (abstain means manual entry).
- `styles.css`: minimal accessible baseline (system font, focus outlines, 44px targets, dark mode, error text with border and "Error:" prefix; no inline styles).
- `src/pairing.js`: one-time pairing links. A link is `https://HOST/#pair=CODE`; the FRAGMENT never reaches the server or its logs. On load `main.js`
  strips it with `history.replaceState` before anything else, redeems it (`POST /v1/pair/redeem`), keeps the resulting token in memory only
  (never in storage or the URL; it SURVIVES lock so only the passphrase/passkey is re-entered; cleared by "Sign out / forget this device", by any 401, and on page reload/close) and continues to the normal unlock/onboarding screen with clear states (pairing, paired, expired/used, offline, rate limited).
  "Add a device" (unlocked, admin token in memory) creates a link with a copy button and expiry countdown. Pairing grants API access only and
  carries NO key material: the new device still needs the passkey, passphrase or recovery key. A paired token is `rw`, so it cannot add devices.
- `src/stepup.js` + `app.stepUp(action)`, `app.enableStepUp()`, `app.sensitiveRequest(method, path, action)`, `app.stepUpEnabled`: human step-up. Asks the worker for a
  single-use challenge for one action, runs `navigator.credentials.get` with `userVerification: 'required'` and `allowCredentials` from the stored ids
  (`aegistor.stepup.ids`, ids only), exchanges the assertion for a 5 minute token kept in memory only (cleared on lock, forget, 401/403). The passkey created at onboarding
  is registered automatically (public key via `getPublicKey()`, ES256 only) when a worker and token are present; otherwise "Enable step-up passkey" creates a dedicated
  ES256 passkey and registers it (needs the admin token). The "Sensitive actions" fieldset has a `role="status"` `aria-live="polite"` state line and a "Confirm with
  passkey" button; no inline scripts, CSP unchanged. No existing UI action calls a protected worker route yet, so nothing else is gated; future delete/export/key actions must use
  `sensitiveRequest`. A failed step-up is never treated as a dead bearer token. Not verified in a real browser or with a real authenticator.
- `src/autolock.js`, `src/app.js`, `src/config.js`.
- `scripts/serve.js`: dev server, node `http` only, 127.0.0.1, path allowlist, CSP header. `WORKER_ORIGIN=https://... npm start`.

Test: `npm test`. License: Apache-2.0 (see root LICENSE).

## Connect an agent (locked decision 2)

`src/agents.js` (pure logic, tested) and the "Connect an agent" panel in `src/main.js` (DOM glue, checked once in a real browser, no automated UI tests).

- **Stored in the encrypted vault** (state schema 2, `agents`; schema 1 states still load). The server never sees names, keys or policies.
- **Templates only:** Read only, Log expenses, Everything except delete, Custom (a bounded subset of scopes). `write:delete` / `delete_expense` can never be granted, enforced in the builder, in record validation and when decoding state.
- **Expiry is required**, from one hour to 366 days out, with a time zone. An agent that declares a server address (calls the Worker directly) is capped at 90 days, because the Worker keeps trusting its key until `AGENT_KEYS` is re-set and redeployed.
- **Names** may not contain control, invisible, direction-changing or tag characters, and their letters must come from one writing system (no Latin + Cyrillic look-alike mixes). Every agent is listed with its key fingerprint, the real identity when two names look alike.
- **Public Ed25519 keys only, pasted.** Private material is rejected, and so are weak keys: WebCrypto accepts ANY 32 bytes as an Ed25519 key (identity point, small-order points, non-points), which would let others forge that agent's signatures. `packages/agent-identity/src/key.js` accepts only canonical points in the prime-order subgroup (checked on connect, and in the Worker's `AGENT_KEYS` parser). Fetching a key from a URL is not offered: the app's CSP is `connect-src 'self'`, so the browser could not do it.
- **Connecting needs a fresh passkey confirmation** (`agent_permission` step-up, asked every time, never cached). With no enrolled step-up passkey, or no server connection, it is refused. **Revoking needs none** (it only tightens access): it writes a tombstone that wins every merge, so a stale device cannot bring an agent back. A revoked key cannot be connected again.
- `decideForAgent` denies unknown, revoked and expired agents before the policy engine runs; the local MCP bridge is meant to call it. **That wiring is not done yet.**
- **Server allowlist:** the panel shows the `AGENT_KEYS` JSON (active agents that declared an https origin). Revoking is immediate locally, but the Worker keeps trusting a key until you set that secret and redeploy (locked decision 7).
- No policy editing in v1: revoke and reconnect.

**Unverified first sync.** A device that has never seen the vault (no trust anchor) and finds a non-empty server vault shows a banner and blocks agent grants and the key list until the user confirms. The flag is persisted, so locking and unlocking does not clear it. Revoking stays allowed (it only tightens access). Hosts of the bridge should pass `trusted: () => !app.firstSyncPending` to `policyFromVault`. Not yet built: pinning the latest revision in the recovery kit.

Not verified: the step-up path with a real authenticator (tests use synthetic assertions), other browsers and mobile.

## Bridge adapters (`src/bridge-adapters.js`)

`policyFromVault` and `storeFromVault` run the real MCP bridge over the real vault state and agent records. State is read fresh on every tool call, so a revocation or expiry (including one synced from another device) applies to the agent's very next call. Writes are serialised and saved through a caller-supplied `save`.

The bridge's tools and the vault's data do not match one to one. The adapter refuses what the vault cannot represent instead of dropping it:

| Bridge | Vault | Behaviour |
|---|---|---|
| `merchant` | `description` | mapped |
| `notes` | no such field | refused (`-32602`) |
| free-text `category` | fixed set (`food`, `transport`, `housing`, `health`, `shopping`, `other`, none) | other values refused |
| `link_receipt` | human-confirmed receipts tied to the amount | refused: an agent cannot attach a receipt |
| `delete_expense` | no delete operation | refused (and no template can grant it) |

Receipts: no agent template or custom scope grants `write:receipt` any more (and record validation rejects it), because the vault only holds human-confirmed receipts. The adapter still refuses `link_receipt` on its own.

**Not done:** a process that actually hosts the bridge. A Node bridge cannot reach the vault today: the wrapped keys live in the browser's storage, so a separate process has no way to unlock the vault, and nothing routes `approve` / `stepup` prompts to the app. That needs a key-custody and approval-channel design (see the project notes) before it can be built.

## Request-bound confirmation (`app.confirmSensitive`)

`confirmSensitive({action, bind})` takes a fresh passkey gesture for ONE request digest and has the server verify and consume it
(`POST /v1/stepup/consume`). Nothing is cached; every call needs its own gesture; bad input is refused before any prompt.
`stepupHookFromApp(confirm)` turns it into the `stepup` hook the MCP bridge expects (any failure answers `verified:false`).
Synthetic assertions only; not verified with a real authenticator.

## Sealed inbox for write-only agents (`app.enableAgentInbox`, `app.processInbox`)

`enableAgentInbox()` creates the vault's inbox key (kept only in the encrypted vault) and returns the PUBLIC key plus its
fingerprint to hand to the agent out of band. `processInbox()` pulls pending items from the server, opens them locally, verifies
the agent's signature against the connected agent record, applies that agent's policy (scope, filters, hourly and total caps,
expiry, revocation), adds what is allowed, saves, and removes items from the server only once the server has acknowledged the vault
change. Replays are blocked by a bounded `seen` list inside the vault. Only `add_expense` is possible this way; anything the policy
would have to ask a human about is refused (an offline agent cannot be asked). Blocked while a first sync is unverified.
Synthetic assertions only; not audited.

