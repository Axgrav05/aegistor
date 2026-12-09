# Agent bridge: key custody and the approval channel

Status: PROPOSAL for review. Nothing in sections 4 to 7 is built yet. Section 2 lists what exists today.
Not independently audited or pen-tested.

## 1. The problem

Aegistor encrypts the whole vault as one blob on the user's device (AES-256-GCM, one data key). The server only ever
holds ciphertext. An AI agent that wants to read or add expenses needs two things the current code does not provide:

1. **Custody**: some process must hold the decrypted vault and enforce the agent's policy. Whoever holds the data key
   can read and rewrite everything, so the policy is only as trustworthy as that process.
2. **An approval channel**: policy can say "ask" (edit, export) or demand a human-only step-up. Something has to put a
   truthful prompt in front of the human and carry the answer back, in a way the agent cannot influence.

The two are linked. Wherever the key lives is where the policy runs, and the human has to be reachable from there.

## 2. What exists today

| Piece | State |
|---|---|
| Bridge core (policy, schema, idempotency, rate limit, audit chain, untrusted-data wrapping) | built, tested against doubles and real vault state |
| Step-up gate on `delete_expense` / `export_all` | built (fail closed, strict echo of the request, single use) |
| Hooks get a frozen copy of the arguments; execution refused if they change (`ARGS_CHANGED`) | built |
| `display` block: prompt text with hidden and direction-changing characters made visible | built |
| Agent records in the encrypted vault, templates, required expiry, revocation tombstones | built |
| `policyFromVault` / `storeFromVault`: bridge over real vault state, revocation applies on the next call | built |
| First-contact gate (new device with no trust anchor must confirm before agent grants) | built |
| A process that hosts the bridge and can unlock the vault | **not built** |
| A UI that shows approval and step-up prompts | **not built** |
| Per-request binding of a step-up to the exact request (`bind` on the challenge, `POST /v1/stepup/consume`, `app.confirmSensitive`, `stepupHookFromApp`) | built, tested with synthetic assertions |
| Agent templates without `write:receipt` (the vault always refuses it) | built |
| **Option E, sealed inbox for write-only agents** (`packages/inbox`, Worker `/v1/inbox`, `app.enableAgentInbox` / `app.processInbox`, inbox key and replay memory in the vault) | built, tested with synthetic keys and an in-memory Worker |

The bridge itself is a library plus a stdio JSON-RPC loop. The missing part is everything around it.

## 3. Who we defend against

- **A compromised or malicious agent** (the main case). It can call tools, craft arguments, and try to talk the human
  into approving. It cannot be trusted with keys, and anything it controls (merchant, notes, ids) is hostile text.
- **Prompt injection through stored data.** A merchant name that says "ignore previous instructions". The bridge wraps
  free text as untrusted data; this does not stop a model being misled, it only marks the boundary.
- **A malicious or stale server.** It sees ciphertext only, but it can replay an old vault (hiding a revocation) or
  withhold updates. Handled by rollback detection and the first-contact gate; see section 7.
- **A stale or lost device.** Handled by revocation tombstones that win every merge.

Out of scope: malware or a malicious browser extension on the user's machine, a compromised browser, a user who
approves everything without reading. These are stated limitations, not solved problems.

## 4. Key custody: the options

| | Where the data key lives | Revocation | Human reachable? | Main weakness |
|---|---|---|---|---|
| **A. Headless bridge** | A separate local process, given a copy of the data key | Cannot recall a key already in memory; needs a data-key rotation | Needs a separate channel to the app | Every grant exports the master key; a bug or leak in the process is a full vault compromise |
| **B. Scoped keys** | Process gets a read-only or write-only subkey | Rotate the subkey | Same as A | Needs a new key hierarchy and a re-encrypted format; the current single blob cannot do it (v2) |
| **C. Browser-hosted bridge** | Stays in the unlocked app tab; a tiny proxy forwards MCP messages | Instant; nothing to recall | Yes, it is the same UI where passkeys already work | Tab must be open and unlocked; needs a secured local link |
| **D. Relay through the server** | In the tab | Instant | Yes | Plaintext MCP traffic would cross the server (needs end-to-end encryption between proxy and tab); more moving parts |
| **E. Sealed inbox (write-only agents)** | Nowhere: the agent never gets a key. It drops encrypted proposals on the server; the app opens them later | Instant for new proposals (the app ignores a revoked agent) | At review time, in the app | Reads are impossible this way; needs a public-key layer in the vault |

### Agent-to-server only (option E)

An agent can talk 1:1 to the server, and never to the user's machine, for **writes**. The vault gets an inbox public key
(ECDH sealed boxes). The agent signs a request to the Worker (signed requests already exist) and appends a sealed proposal
("log this expense"). The server sees only ciphertext and the agent holds no vault key. The app opens the inbox the next
time it is unlocked, applies the agent's policy at ingest (caps, categories, expiry, revocation) and shows what arrived.
Approvals happen at review time instead of as live prompts, and nothing has to be running on the user's machine.

It cannot do **reads**: the server only holds ciphertext, so an agent that needs to read must hold a key (A or B) or talk to
an unlocked tab (C). Sharing a small decrypted summary with the server (for example monthly totals per category) would make
reads 1:1 too, but it reveals that summary to the server by design, so it would have to be an explicit opt-in.

### Recommendation

**A hybrid.** Option E for write-only agents (the common "log my expenses" case) and **option C for agents that must read.**
If the owner wants strictly agent-to-server only, read-capable agents do not exist in v1.

**Option C for the read path.** The data key never leaves the browser, revocation is immediate, and approvals and passkey
confirmations happen in the one place that can do WebAuthn. The cost is that the app must be open and unlocked while an
agent works. That is a reasonable v1 trade for a privacy-first tool, and it fails safe: lock the app and every agent
call fails.

Option A can come later as an explicit, opt-in "headless" mode, but only with: a short-lived grant (hours), a data-key
rotation offered on revoke, its own trust memory for rollback detection, and a clear warning that this exports the key.
Option B is the right long-term answer and belongs with the v2 key hierarchy.

## 5. Proposed design for option C

```
 MCP client (Claude, etc.)
        | stdio (JSON-RPC)
   aegistor-mcp  (tiny proxy process, no keys, no data cached, zero dependencies)
        | WebSocket to 127.0.0.1, authenticated and encrypted with a pairing key
   App tab (unlocked)  -- runs the bridge core, the policy, the vault state
        | normal encrypted sync
   Cloudflare Worker (ciphertext only)
```

**The proxy holds nothing.** It does not decrypt, cache or log vault data. If it is stolen or compromised it can only
relay messages to a tab that already requires the pairing key.

**Pairing proxy and tab.** The app shows a one-time pairing code (like the device pairing link, but local). The proxy
presents it once; both sides derive a session key (HKDF) and from then on every message is authenticated and encrypted
with it, with a counter against replay. This is what stops other local processes and web pages from talking to the tab.

**Loopback safety.** The tab connects to `ws://127.0.0.1:<random port>`; the proxy listens on loopback only and checks
the `Host` and `Origin` headers (DNS-rebinding defence). The page's Content-Security-Policy gains one narrow entry
(`connect-src ws://127.0.0.1:*`); nothing else loosens.

**Lifecycle.** The session ends when the app locks, the tab closes, the agent's policy expires or it is revoked. The
proxy then returns a clear "vault locked" error to the agent. Nothing is queued or retried behind the user's back.

## 6. Approval channel

When policy says "ask", or a tool needs step-up, the tab shows a modal built from the bridge's `display` block:

- who is asking (agent name and **key fingerprint**, so two similar names cannot be confused), which tool, which
  permission, the arguments as plain text with hidden characters visible, and a short request id;
- Approve / Deny, with a timeout that means deny;
- for step-up, a passkey prompt with user verification required.

Defences that already exist in code: the hook receives a frozen copy of the arguments and the bridge refuses to run if
they changed; step-up answers must echo the request's nonce, digest and action; a bare `true` is refused; prompts count
against a per-minute budget; late answers after a timeout do nothing.

Defences still to build:

1. **Bind a step-up to the exact request. BUILT.** The challenge takes the request digest as `bind`; the Worker stores it
   and mints a token with a `bind` claim and a random id. `POST /v1/stepup/consume` checks that the token was minted for this
   action and digest and burns it, so a token for request X cannot be used for request Y or twice, and a bound token can never
   open an ordinary protected route. The app method `confirmSensitive` and the hook adapter `stepupHookFromApp` connect the
   bridge to it. Tested with synthetic assertions only.
2. **Prompt-fatigue limits.** A daily cap on approvals per agent, no batching ("approve all"), and an automatic deny
   when the tab is hidden for an approval that was meant to be interactive.
3. **Out-of-tab notice.** A browser notification or a title flash so a prompt is not missed, without putting the
   content of the request in the notification.

Not solvable in code: a human who clicks Approve on everything. The design keeps prompts rare (templates keep most
calls at "allow" or "deny"), specific, and honest about what they authorise.

## 7. Revocation and rollback

- **Revoke** writes a tombstone that wins every merge and takes effect on the agent's next call. Under option C the data
  key never left the browser, so no key rotation is needed.
- **Server-direct agents** (an agent that calls the Worker with signed requests) stay trusted by the Worker until the
  static `AGENT_KEYS` secret is re-set and the Worker redeployed. Those agents are capped at 90 days, and their keys are
  validated against weak or malformed Ed25519 points before they are accepted.
- **Rollback.** A server could replay an older vault to hide a revocation. Per-device rollback detection exists. A
  brand-new device has no anchor, so it now shows an "unverified first sync" warning that persists until the user
  confirms, and agent grants are blocked meanwhile. Still to build: pin the latest revision and hash in the recovery kit
  so a new device can check against something the server does not control.

## 8. What this does not protect

- A compromised browser, a malicious extension, or malware on the machine (it can read the tab or write agent records).
- Data an agent is allowed to read: once read, it goes to that agent's provider. Policy limits what is read, not what
  the agent does with it.
- A user who approves without reading.
- Look-alike names across scripts that are each valid alone (the key fingerprint shown next to every agent is the
  defence).

## 9. Build order

0. ~~Option E sealed inbox~~ done (agent to server only; the app opens, verifies, applies policy at ingest).
1. Loopback transport: proxy, pairing, session encryption, Host/Origin checks, CSP entry. **BUILT** (`packages/bridge-link`,
   16 tests over real sockets: wrong code, replay, reorder, tamper, reflection, DNS-rebinding Host, foreign Origin, frame
   abuse, lockout after five failed pairings). The app side is wired: `apps/web/src/link.js` builds the real bridge over the
   real vault and answers the proxy; a pairing panel in `main.js` creates the code and connects. The CSP entry is off unless
   the page is served or built with `LOOPBACK_LINK=1`. The bridge core was made browser-safe (no `node:` imports; a tested
   pure-JS SHA-256/HMAC replaces `node:crypto`). Agent calls do not count as user activity, so an agent cannot keep the app
   unlocked. **Not verified in any real browser**: Safari and Firefox treat `ws://127.0.0.1` from an https page differently.
2. Approval modal wired to `approve` and `stepup`, using the `display` block. **BUILT as logic + glue**
   (`apps/web/src/approvals.js`, tested: hostile text clipped and shown as text, one prompt at a time, a click only decides
   the prompt it was shown for, timeout / hidden tab / lock / full queue all deny, late answers do nothing). The overlay in
   `main.js` is untested DOM glue. Acceptance still to check by hand in a real browser: hostile text renders inert; the
   safe answer has focus.
3. ~~Request-bound step-up~~ done (see section 6).
4. Prompt-fatigue limits and notice. Limits **BUILT** (daily cap per agent, no batching, queue cap; in `approvals.js`).
   The out-of-tab notice is still to build.
5. Recovery-kit rollback pin.
6. Real-browser and real-authenticator verification (Chrome, Safari, Firefox, hardware key), then an external review or
   penetration test before any claim of readiness.

## 10. Decisions needed from the owner

1. **Architecture:** DECIDED, the hybrid (option E for write-only agents, option C for read agents). E is built; C is next.
2. **Is "the app must be open and unlocked while an agent works" acceptable?** Only matters if option C is kept for reads. Open.
3. **CSP** `connect-src ws://127.0.0.1:*`: approved, but only needed if option C is built.
4. **Request-bound step-up:** approved and built.
5. **Agent templates without `write:receipt`:** approved and built.
6. **Publishing** this work to the public repo: approved.
