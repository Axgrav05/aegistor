# @aegistor/agent-identity

Zero-dependency verification of Web Bot Auth style HTTP Message Signatures (RFC 9421) for
**declared** agents. Node 22, ES modules, Ed25519 via WebCrypto. No network access: the caller
supplies key material through `resolveKey`. License: Apache-2.0.

## API

```js
import { verifyAgentRequest, classifyRequest, createMemoryReplayCache, signRequest } from '@aegistor/agent-identity';

const result = await verifyAgentRequest(
  { method: 'GET', url: 'https://host.example/path?q=1', headers },   // public URL as the client saw it
  {
    resolveKey: async (signatureAgent, keyid) => jwkOrNull,  // Ed25519 public JWK {kty:'OKP',crv:'Ed25519',x}
    replayCache: createMemoryReplayCache(),                   // required; fail closed
    now: Date.now(), maxSkewSeconds: 30,                      // defaults: now=Date.now(), 30s
    requiredTag: 'web-bot-auth',                              // default
    requiredComponents: ['@method', '@target-uri', 'signature-agent'], // default; signature-agent always enforced
    requireContentDigest: true,                               // REQUIRED on write endpoints: pass request.body, covers content-digest (sha-256)
    maxLifetimeSeconds: 300,                                  // default 300
    preAuthRateLimit: ({ signatureAgent, source }) => true,   // optional, runs before resolveKey
    maxLifetimeSeconds: 3600, requireNonce: true, requireExpires: true, keyidIsThumbprint: false,
  });
// {ok:true, agent:{keyid, signatureAgent}} | {ok:false, reason:'<code>'}
```

- `classifyRequest(req, opts)` -> `"declared" | "invalid-signature" | "undeclared"`;
  `classifyRequestDetailed` also returns `agent` / `reason`.
- `signRequest(req, {privateKey, keyid, signatureAgent, ...})` returns new headers (for tests and
  first-party clients).
- `buildSignatureBase`, `createMemoryReplayCache`, `parsePoppySessionHeader` (UNVERIFIED stub).
- Errors: `AgentIdentityError` (base, has `.code`), `SignatureParseError`, `SignatureVerifyError`,
  `AgentIdentityConfigError`. Bad requests return `{ok:false, reason}`; misconfiguration throws.

Replay cache contract: `checkAndStore(key, expiresAtSec, nowSec)` atomic, true if fresh. The
bundled cache is single-process; use a shared atomic store (e.g. SET NX) for multiple instances.

## Supported subset (everything else is rejected)

Headers: `Signature-Input`, `Signature`, `Signature-Agent` (each at most once; max 8 KiB).
Parsed with a strict RFC 8941 subset: dictionaries of inner lists / byte sequences / strings;
integer and string parameters; lowercase keys. Rejected: tokens, decimals, booleans, bare keys,
duplicate labels or parameters, trailing commas, non-ASCII, component parameters (`;sf`, `;key`,
`;bs`, `;req`, `;tr`, `;name`), unknown signature parameters.

Signature parameters: `created` (required), `expires`, `keyid`, `alg` (must be `ed25519`),
`nonce`, `tag` (must equal `requiredTag`).

Covered components: `@method`, `@authority`, `@target-uri`, `@path`, `@query`, any lowercase
header field (including `signature-agent`), plus the `@signature-params` line. Not supported:
`@scheme`, `@request-target`, `@status`, `@query-param`, `signature`, `signature-input`.
Multiple values of a covered header are joined with `, `; CR/LF/NUL in values reject.

`Signature-Agent` is accepted as an sf-string (`"https://agent.example"`) or a dictionary with
one member whose label equals the signature label; it must be an `https:` URL without
userinfo or fragment. `signature-agent` must be covered by the signature (always enforced).

If several labels exist, exactly one must carry the required tag; others are ignored (but must
still parse).

## Security notes

- Order: parse, policy, time window, key lookup, Ed25519 verify, THEN replay cache insert, so
  unauthenticated traffic cannot fill the cache. Cache full => reject (no eviction).
- Replay key: `signatureAgent|keyid|nonce`. Without a nonce (only if `requireNonce:false`) it is
  `created` + signature hash, which blocks exact replays only.
- Only components listed in `Signature-Input` are protected. The default set
  (`@authority`, `signature-agent`) does NOT bind method, path or body; a captured signature
  could be replayed on another path until nonce/expiry stops it. Require `@method`,
  `@target-uri` (and a content digest header) for state-changing endpoints.
- Pass the externally visible URL, not the proxy-internal one, or `@authority` will mismatch.
- `resolveKey` errors are swallowed to a fixed reason code (no message leaks). Private JWKs (`d`)
  are rejected. The Ed25519 verification itself is done by WebCrypto; no secret comparisons are
  done in JS. `keyidIsThumbprint` (RFC 7638) is optional. Key directory fetching, SSRF
  defences, caching and key rotation belong to the caller.
- Lifetime: `expires - created <= maxLifetimeSeconds`, `created` not later than `now + skew`.

### "undeclared" is not "human", and never trusted

`undeclared` only means the client did not claim an identity. Scrapers, malicious agents and
humans all look identical. Treat it as untrusted: no agent privileges, no assumption of human
presence, and keep ordinary authentication and limits. `declared` proves control of a key
published by the Signature-Agent origin, not good behaviour or user authorization; the
authorization to act on a user's data must still come from the user (see doc 05).
`invalid-signature` (including a bare `Signature-Agent` claim or a signature with a different
tag) is a failed claim: deny or rate-limit harder than undeclared.

## Conformance caveats

Tested only against this package's own signer (`signRequest`), not external vectors. No RFC 9421
Appendix B vector is reproduced because the key and signature bytes could not be recalled with
certainty. Before relying on interop, test against real Web Bot Auth traffic or the RFC and IETF
web-bot-auth draft vectors, in particular: `Signature-Agent` serialization differs across drafts
(bare vs quoted vs dictionary), `alg` may be omitted by some clients (we require it), and
`@target-uri` uses WHATWG URL normalisation (percent-encoding and dot-segment edge cases may
differ from the client's string). `npm test` runs `node --test` (Node 22 does not accept a
`test/` directory argument).

## Poppy

`parsePoppySessionHeader` base64url-decodes a `Poppy-Session` JWT and returns
`{verified:false, header, payload}`. It is UNVERIFIED (no signature, audience, expiry or
method/URL binding check) and must not be used for decisions. Full Poppy verification (delegated
key via client metadata `jwks_uri`, ES256, binding) is future work.

## Hardening notes
- Default covered components are `@method`, `@target-uri` (implies authority, path, query) and
  `signature-agent`, so a signature cannot be replayed on another method/path. Write endpoints
  must set `requireContentDigest: true` and pass `request.body`; the body is checked against a covered
  sha-256 `content-digest`. `signRequest({body})` adds and covers the digest.
- `Signature-Agent` is vetted before `resolveKey` (https, no IP literals, ports, userinfo, fragment,
  localhost / `.local` / `.internal` / single-label hosts) and returned as a normalized lowercase origin.
- Replay cache entries live through `expires + skew + 1`; the in-memory cache has per-agent and per-key
  quotas (`maxPerAgent`, `maxPerKey`) and expiry-heap cleanup. Custom caches receive `scope` as 4th argument.
- Headers may be a plain object, `Headers`, `Map` or an array of `[name, value]` pairs.
