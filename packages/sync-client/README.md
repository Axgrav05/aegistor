# @aegistor/sync-client

Syncs one opaque encrypted envelope (`{v, alg, iv, ct}`) with a server. The
client never decrypts. It provides optimistic concurrency, conflict merge
through a caller callback, rollback detection, and a single-slot offline queue.

Zero dependencies. Node 22+. License: Apache-2.0.

## Usage

```js
import { SyncClient } from '@aegistor/sync-client';

const client = new SyncClient({
  transport,   // { get(), put(envelope, {ifMatchRev}) } - see below
  memory,      // { load(), save(state, {expectVersion}) } - persistent local trust state (compare-and-set)
  merge: async (remoteEnvelope, localEnvelope) => {
    // caller decrypts both, merges, re-encrypts, returns a new envelope
    return reencrypt(mergeplain(decrypt(remoteEnvelope), decrypt(localEnvelope)));
  },
  maxAttempts: 5,                 // total PUT attempts per push
  backoff: { baseMs: 250, maxMs: 10_000 },
  maxRevJump: 1000,               // larger server rev jumps throw TrustJumpError...
  acceptJump: async (info) => false, // ...unless this returns true
  verifyEnvelopeRev: async (envelope, rev) => decryptAad(envelope).rev === rev,
  lock: (fn) => navigator.locks.request('aegistor-trust', fn), // cross-tab
});

const snap = await client.get();                 // read, build edit from snap
const { rev } = await client.push({ envelope: localEnvelope, baseRev: snap.rev });
```

### Transport

`get()` resolves to `{rev, envelope, etag?}`. `put(envelope, {ifMatchRev})`
resolves to `{rev}`. Transports signal failures by throwing errors whose
`code` is one of:

| code | meaning | client behavior |
|---|---|---|
| `CONFLICT` (carries `currentRev`) | stale `ifMatchRev` | refetch, `merge`, retry (bounded) |
| `PRECONDITION_REQUIRED` (428) | unconditional write refused | surfaced, no retry |
| `TOO_LARGE` (413) | over size cap | surfaced, no retry |
| `UNAUTHORIZED` | credentials rejected | surfaced |
| `NETWORK` | unreachable | surfaced; `flush()` keeps the pending write |

The exported error classes (`Conflict`, `Network`, ...) can be thrown directly
by a transport. Matching is by `code`, so other error classes also work.

### Trust state (rollback detection)

`memory` stores `{lastSeenRev, digest}`, where `digest` is the SHA-256 of the
canonical JSON of the envelope last seen at `lastSeenRev`.

Every `get()` rejects with `RollbackDetected` when the server rev is lower than
the trust held when the request was issued, or equal with a different digest.
(Comparing to the pre-request floor means a slow read overtaken by a newer
concurrent read is not a false rollback; it is returned without regressing trust.)

Trust advances only after a snapshot passes these checks, or after the server
acknowledges a `put`. A failed read, a failed write, or a failed `memory.save`
leaves the state unchanged. Malformed stored state throws `TRUST_STATE_CORRUPT`.

**Atomicity.** All trust read-modify-write steps run through an in-process
promise mutex, and `memory` supports compare-and-set: `load()` may return a
`version`; the client calls `save(next, {expectVersion: version})` and the
memory must throw `TrustVersionConflict` (code `TRUST_VERSION_CONFLICT`) on
mismatch (the client reloads and retries). It should also refuse to lower
`lastSeenRev`. For multiple tabs, pass `lock` (Web Locks, or a function that
runs the callback inside one IndexedDB readwrite transaction); the in-process
mutex alone cannot see other tabs.

**Bounded jumps.** A rev advance larger than `maxRevJump` (default 1000) throws
`TrustJumpError` unless `acceptJump({lastSeenRev, serverRev, jump})` returns
true. `verifyEnvelopeRev(envelope, serverRev)` runs on every read before trust
advances; return false (or throw) to reject, e.g. after decrypting and comparing
the AAD-bound rev. A false return throws `EnvelopeRevMismatch`.

### push({envelope, baseRev})

`baseRev` is required: the server rev of the snapshot the envelope was built
from. It is sent unchanged as `ifMatchRev` on the first PUT, so a server that
moved since the caller's read answers `CONFLICT`. Missing or non-integer
`baseRev` throws `BaseRevRequired`. On `CONFLICT` it refetches, calls
`merge(remote, local)`, validates the result is exactly `{v, alg, iv, ct}`
(`v` string or integer, others strings; else `InvalidMergeResult`), sleeps with
jittered exponential backoff, and retries. After `maxAttempts` PUTs it throws
`RetriesExhausted`. Without a `merge` callback it throws `MergeRequired`.

### Offline queue

`enqueue(envelope, {baseRev, replace?})` holds one pending write (`baseRev`
required, as for `push`). `flush()` attempts delivery and returns
`{status: 'synced'|'offline', ...}`, or `null` when nothing is pending. The
pending write is kept on every failure, and a write that was replaced during
the flush is never cleared. `discard()` drops it.

### Backoff

`backoffDelay(attempt, {baseMs, factor, maxMs, random})` uses equal jitter: the
delay is drawn from `[cap/2, cap)`, where `cap = min(maxMs, baseMs * factor^(attempt-1))`.
Pass `backoff.random` and the `sleep` option for deterministic tests.

## Known blind spot: first use

A device with no stored trust state (`lastSeenRev` is null) cannot tell a
current envelope from a rolled-back one. It accepts whatever the server serves
first. Once a revision is recorded, rollback is detected. This is a deliberate
limit, and the test suite pins it. Mitigations sit outside this module, for
example checking against the owner's other devices or binding the revision into
the envelope AAD.

## Non-goals

- No encryption or decryption. Envelopes are opaque.
- No persistence beyond the injected `memory` and the in-memory single pending slot.
- No automatic retry for network errors. The caller decides when to `flush()`.

## Tests

```
npm test
```

The test runner uses the `node --test` glob form. Node 22.14 does not accept a
directory argument to `node --test`.
