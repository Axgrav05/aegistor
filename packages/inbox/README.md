# @aegistor/inbox

Sealed inbox for **write-only agents** (option E in `docs/agent-bridge-design.md`). Zero dependencies, WebCrypto only.
Not independently audited.

An agent never holds a vault key. It encrypts a proposal ("add this expense") to the vault's inbox **public** key and signs it
with its own Ed25519 key, then posts the sealed text to the server (`POST /v1/inbox`, a signed request). The server stores
ciphertext only. When the owner's app is unlocked it opens the proposal, **verifies the agent's signature against the
connected agent record in the vault**, applies that agent's policy, and only then adds the expense.

- `generateInboxKeyPair()` (owner): ECDH P-256. The private JWK belongs only in the encrypted vault.
- `sealProposal({recipientPublicJwk, proposal, agent:{privateKey, keyid}})` (agent): ephemeral ECDH + HKDF-SHA256 + AES-256-GCM,
  signed inside the box, bound to the recipient fingerprint. Only `add_expense` is accepted; 6 KB plaintext / 8 KB sealed limit.
- `openProposal({privateJwk, sealed, resolveAgent})` (owner): never throws on hostile input; returns `{ok:false, reason}`.
  Refuses wrong recipient, undecryptable, unknown/revoked agent (resolver returns null), bad signature, stale (30 days) or future (5 min).
- `looksSealed(text)` (server): structural check without any key.

Why the signature is inside: sealed boxes are anonymous, so anyone who has the public key could forge "from agent X". Attribution
comes only from the inner signature, which the server cannot forge for a connected agent.

Replay: the id of every applied proposal is returned so the owner can remember it (the app keeps a bounded `seen` list in the vault).

Limits and honesty: synthetic tests only; no forward secrecy for the recipient key (compromise of the inbox private key opens
past sealed proposals still on the server; the app deletes them after ingest); the inbox public key must reach the agent out of
band, because fetching it from the server would let a malicious server substitute its own.
