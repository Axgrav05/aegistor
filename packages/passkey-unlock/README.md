# @aegistor/passkey-unlock

Pure logic around WebAuthn + PRF extension. No DOM access: inject a `navigator.credentials`-like object. Tested with a mock authenticator only; never exercised against real browsers.

## API
- `buildCreateOptions`, `buildGetOptions`: option objects with `extensions.prf.eval.first` (32-byte salt), `userVerification: "required"`, algs ES256/EdDSA/RS256.
- `detectPrfSupport(createResult)` -> `{supported, evaluatedAtCreate, needsAssertion, prfFirst?}`; `enrollPasskey(...)` re-evaluates with an assertion when PRF is only returned on get.
- `deriveKekFromPrf(prf, {credentialId, purpose})`: HKDF-SHA256, length-prefixed domain-separated info; rejects < 32 byte PRF output. Returns a 32-byte KEK.
- Enrollment records (`makeEnrollment`, `addEnrollment`, `removeEnrollment`, `revokeEnrollment`, `activeCredentials`): immutable state `{enrollments, hasRecoveryWrapping}`. Removing/revoking an enrollment that would leave zero active enrollments throws `LAST_UNLOCK_METHOD` unless `hasRecoveryWrapping` is true (counted after the change, over every entry with that canonical id). Credential ids and salts are strict canonical base64url; non-canonical forms (e.g. `AR` for `AQ`) are rejected with `PasskeyError`.
- `unlock({methods, verify})`: **`verify(kek, method) -> Promise<true>` is required** (throws `INVALID_INPUT` otherwise); a KEK that fails verification, is the wrong size, or throws is zeroed.
  Original description: tries `{type, run}` methods in order (passkey, recovery, passphrase); returns `{type, index, kek}`. Failure is a single `UnlockError` listing only attempted types, never causes. `passkeyMethod(...)` builds a passkey method.

## Browser support (UNVERIFIED, check release notes)
PRF availability varies by browser, OS, authenticator and credential manager, and changes often. Platform status in `.docs/03-platform-passkey-matrix.md` is provisional and partly from reports: Windows Hello PRF, Safari with external keys, and some password managers are uncertain. Always test at enrollment and degrade to recovery key/passphrase. Never rely on PRF alone.

## Security notes
- PRF output and KEKs are never logged. Revoked-credential records are kept for audit but not offered.
- All-zero / constant PRF output is rejected (`PRF_INVALID`; treated as unsupported at enrollment). Inputs are size-capped before decoding.
- **Revocation is local bookkeeping only.** `revokeEnrollment` marks the entry `revoked` and drops its `wrappedDekRef`, but a malicious server that still holds the wrapping can serve it, and a revoked passkey can still derive the same KEK from the authenticator. Real revocation ALSO requires the server to delete that wrapping AND the client to rotate the DEK (crypto-core `rotateDek`, then re-wrap for the remaining methods at the new epoch). Enrollment state must live inside AEAD-protected state (e.g. inside the encrypted state blob): server-held JSON can be stripped, reordered or rolled back (e.g. removing the `revoked` flag).
- Platform (device-bound) passkeys differ per device: enroll each device.
- The orchestrator swallows errors by design; callers needing diagnostics must log non-secret context themselves.
- All enrollments in one assertion must share a prfSalt (the first active one is used).

## Known limits
- No attestation/assertion signature verification (server-side concern; PRF unlock is local).
- No real WebAuthn tested. Test script uses `node --test test/*.test.js` (Node 22.14 rejects bare `test/`).
