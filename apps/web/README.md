# web

Static, dependency-free browser app skeleton for Aegistor. ES modules under `src/` import the repo packages by relative path.

Status: skeleton. Logic modules are tested in Node with mocked browser APIs; the DOM glue (`src/main.js`) and real WebAuthn/fetch behavior have NOT been verified in a browser.

- `src/vault.js`: onboarding (DEK, recovery key shown once and re-entered before anything is persisted, optional passphrase, optional passkey) and unlock (passkey PRF, recovery key, passphrase).
- `src/expenses.js`: pure add/edit/list/merge over one encrypted JSON state blob.
- `src/sync.js`: encrypted store over sync-client with the rev-bound opener; fetch transport for the worker, local transport, trust memory.
- `src/receipt-flow.js`: parse proposes; saving needs an explicit user-entered total (abstain means manual entry).
- `styles.css`: minimal accessible baseline (system font, focus outlines, 44px targets, dark mode, error text with border and "Error:" prefix; no inline styles).
- `src/autolock.js`, `src/app.js`, `src/config.js`.
- `scripts/serve.js`: dev server, node `http` only, 127.0.0.1, path allowlist, CSP header. `WORKER_ORIGIN=https://... npm start`.

Test: `npm test`. License: Apache-2.0 (see root LICENSE).
