# Aegistor

Private, end-to-end encrypted personal expense tracker. Self-hosted on your own free cloud account; the server only ever sees ciphertext.

> Status: pre-alpha scaffolding. Not usable yet. Do not store real financial data.

## Principles
- Your data is encrypted on your device before it leaves it.
- Unlock with a passkey (Face ID, Touch ID, Windows Hello, or a hardware key) plus an offline recovery key.
- No accounts on anyone else's server. You deploy your own copy.
- AI agents (via MCP) get scoped, revocable, audited access, never your master key.
- Built from small reusable modules (see `packages/`).

## Layout
- `packages/` reusable modules (see each README)
- `apps/web` the app UI
- `apps/worker` the cloud backend (stores ciphertext only)
- `docs/` public documentation

## Licensing
See [LICENSING.md](LICENSING.md).
