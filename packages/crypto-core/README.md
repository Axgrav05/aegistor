# @aegistor/crypto-core

WebCrypto-only (`globalThis.crypto.subtle`), zero-dependency envelope encryption for Aegistor. Node 22 / modern browsers, ES modules, JSDoc types. Run `npm test` (`node --test "test/*.test.js"`).

## Key hierarchy
`KEK` (from Argon2id / hardware, elsewhere) wraps a random 256-bit `DEK`; the DEK encrypts the state blob and wraps one random per-file key per receipt.

- **Wrapping uses AES-256-GCM, not AES-KW**: AES-KW has no AAD input, so a wrapped DEK could be replayed to another user/device. GCM lets us bind `{userId, deviceId}`.
- All AADs are domain-separated JSON arrays (`aegistor/dek/v1`, `/state/v1`, `/filekey/v1`, `/file/v1`), so fields cannot be shifted between each other. AAD labels are `v2` (they now include `epoch`); `v1` data is not readable.
- **Epoch (DEK generation).** `epoch` (non-negative integer) is bound into the wrapped-DEK AAD, the state AAD and the per-file-key AAD (with `userId`). `rotateDek` returns `epoch = aad.epoch + 1`; the caller must re-wrap the new DEK with that epoch. **Clients must persist the highest epoch (and rev) they have seen and refuse anything older**: the AAD only makes a replayed old wrapping/state fail against a client that expects the newer epoch. File bodies are bound to `(userId, fileId)` and, through their file key, to the epoch.

## API
- `generateDek()`, `generateKek()`, `importKek(raw32)`
- `wrapDek(kek, dek, {userId, deviceId, epoch})` / `unwrapDek(...)` -> `{v, alg, iv, ct}` (base64url)
- `encryptState(dek, bytes, {userId, epoch, rev, version, padding?})` -> `{v, alg, iv, ct, pad}`; `decryptState(dek, env, {userId, epoch, rev, version})`
- `pad` / `unpad`; padding specs `{mode:'pow2', min}` or `{mode:'fixed', buckets:[...]}`. ISO 7816-4 style (`data || 0x80 || 0x00*`), always unambiguous. The pad flag is covered by AAD.
- `encryptFile(dek, bytes, {fileId, userId, epoch})` -> `{v, alg, fileId, wrappedKey:{iv,ct}, iv, ct}`; `decryptFile(dek, record, {userId, epoch})` (context comes from the caller, never from the record)
- `rotateDek({oldDek, newDek, stateEnvelope, aad, newAad?, padding?, fileRecords})` -> `{stateEnvelope, fileRecords, epoch}`; re-encrypts state at epoch+1, re-wraps only file keys; file `iv`/`ct` are returned byte-identical. All-or-nothing (throws before returning anything).
- `openSession(wrappedDek, kek, ctx)` -> `Session` with `encryptState/decryptState/encryptFile/decryptFile/close()`. The DEK is unwrapped via `subtle.unwrapKey` straight into a **non-extractable** CryptoKey, so raw key bytes never enter the JS heap (stronger than import-then-zero). After `close()` every call rejects `SESSION_CLOSED`.
- Errors: `CryptoCoreError` with `code` in `INVALID_INPUT | AUTH_FAILED | SESSION_CLOSED | LIMIT_EXCEEDED | UNSUPPORTED_FORMAT | UNAVAILABLE`. Any tamper, wrong key, or AAD mismatch yields the same `AUTH_FAILED` (no oracle detail).

## Threat model
Protects confidentiality and integrity of stored/synced data against an honest-but-curious or malicious **server/storage/network attacker**: it cannot read data, modify it undetected, swap ciphertext between users, or roll back to an older `rev`/`version` *as seen by a client that knows the expected rev*. Tag checks are done by WebCrypto (constant time); this package compares no secrets itself.

## NOT protected
- Malware, malicious extensions or **XSS on an unlocked session**: an attacker running code in the page can call the Session and decrypt anything. Non-extractable keys stop key export, not use.
- **JS cannot guarantee memory wiping.** `fill(0)` on buffers and dropping references are best-effort; the GC, JIT and swap may leave copies. `close()` makes the API unusable, it does not prove erasure.
- Rollback detection requires the client to track the latest `rev` (the AAD only makes the claim tamper-evident). Ciphertext length leaks unless padding is used; padding is coarse.
- Metadata (userId, rev, timing, file count/size) is visible to the server.
- KEK derivation (Argon2id), hardware key storage and the Rust/WASM implementation live in other packages/docs, not here.

## IV and key-usage limits
Random 96-bit IVs: collision probability is ~q^2 / 2^97; NIST SP 800-38D caps invocations at 2^32 per key. The package counts encryptions per key object in-process (`MAX_INVOCATIONS_PER_KEY = 2^32`, lowerable via `setInvocationLimit`) and throws `LIMIT_EXCEEDED`. **The counter is per process**, not persistent: callers must rotate the DEK well before the budget across sessions (e.g. each state save is one invocation; rotate at a conservative bound such as 2^24). Per-file keys are used once for a body, so they never approach the limit.

## Known limits
- Max state 64 MiB measured AFTER padding (so padded plaintext < 64 MiB; oversize is rejected up front with `INVALID_INPUT`), file 256 MiB (whole-buffer, no streaming). Padding buckets are capped at 64 MiB / 1024 buckets. Base64url lengths are checked before decoding.
- `importKek(raw, {zero:true})` wipes the caller's buffer after import; internal padded/plaintext/file-key buffers are zeroed in `finally`.
- No DEK re-wrap under a new KEK for Sessions (non-extractable); do that with `unwrapDek`/`wrapDek` in the unlock flow.
- `package.json` test script is `node --test "test/*.test.js"` (Node 22.14 fails on `node --test test/`).
