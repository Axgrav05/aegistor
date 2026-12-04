# Aegistor

Private, end-to-end encrypted personal expense tracker. Self-hosted on your own free cloud account; the server only ever sees ciphertext.

> Status: pre-alpha and **unaudited**. It has not had an external security review. Do not store real financial data.

## Principles
- Your data is encrypted on your device before it leaves it.
- Unlock with a passkey (Face ID, Touch ID, Windows Hello, or a hardware key) plus an offline recovery key.
- No accounts on anyone else's server. You deploy your own copy.
- AI agents (via MCP) get scoped, revocable access with an audit-logged, tamper-evident trail, never your master key.
- Built from small reusable modules (see `packages/`).

## Layout
- `packages/` reusable modules (see each README)
- `apps/web` the app UI
- `apps/worker` the cloud backend (stores ciphertext only)
- `docs/` public documentation

## Licensing
See [LICENSING.md](LICENSING.md).

## Limitations (read before trusting it)
- No external security audit. Treat the cryptography and auth code as unreviewed.
- Verified on real hardware so far: passkey (Touch ID, PRF) unlock and sync on macOS Chrome against a Cloudflare test deployment. Other browsers, mobile, hardware keys and the Windows installer are not yet verified.
- Step-up (human-only) authentication is tested with synthetic WebAuthn assertions only, not yet with real authenticators.
- The MCP bridge is a local, hand-written stdio server tested against test doubles. It has not been run against a live vault or checked against the official MCP conformance suite.
- Recovery passphrases use PBKDF2-SHA256 (600,000 iterations), not Argon2id.
- Single user. A compromised browser or device is out of scope.
