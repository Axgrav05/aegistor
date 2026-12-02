# @aegistor/recovery

Recovery key, passphrase KDF and printable recovery sheet. Zero dependencies, WebCrypto only. Outputs raw 32-byte KEKs (Uint8Array) for crypto-core.

## API
- `generateRecoveryKey()` -> `{bytes, text}`. 256-bit random key plus a 24-bit checksum (SHA-256, domain separated), Crockford base32, 56 chars in 7 groups of 8 (no padding).
- `encodeRecoveryKey(bytes)`, `parseRecoveryKey(str)`: tolerant of case, spaces, hyphens, O->0, I/L->1. Throws `RecoveryError` with `code` `INVALID_INPUT | BAD_LENGTH | BAD_CHARACTER | BAD_CHECKSUM`.
- `kekFromRecoveryKey(bytes, {salt?, info?})`: HKDF-SHA256 (`info:''` is distinct from no info), info `aegistor/recovery/kek/v1[|info]`.
- `kekFromPassphrase(passphrase, params?, {kdf?, policy?, minLength?})` -> `{kek, params}`. Returned `params.salt` is a canonical base64url **string** so params survive `JSON.stringify`; stored params may carry the salt as that string or as a `Uint8Array`. Omit `params` to create (random 16-byte salt, PBKDF2-HMAC-SHA256, 600000 iterations); pass the stored `params` to re-derive. Passphrase NFKC-normalised.
- `registerKdf(name, impl)`: **Argon2id hook.** Implement `{defaultParams, validateParams, derive}` and register `'argon2id'`; stored params name the KDF so migration is a re-wrap.
- `renderRecoverySheet(text, {createdAt?})`: plain text with warnings; contains the key and a date only.

## Security notes
- Checksum detects typos; it is not a MAC and gives no secrecy. 24 bits: about 1 in 16M random mistakes slip through.
- Length policy default is 12 grapheme clusters counted after NFKC (combining marks do not inflate it), creation only; override with `policy`. No strength scoring.
- PBKDF2 iterations must be in [600000, 10,000,000] and salt 16..64 bytes, enforced on derive (upper caps stop stored-param DoS); weak stored params fail closed.
- Checksum compare is constant time. Nothing is logged.
- JS cannot zero memory; callers should drop KEK/key references promptly.

## Known limits
- PBKDF2 is not memory-hard; Argon2id WASM is not yet implemented.
- Printed sheet security is the user's physical custody.
- The test script uses `node --test test/*.test.js` because Node 22.14 rejects a bare `test/` directory argument.
