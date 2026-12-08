# @aegistor/bridge-link

The encrypted loopback link for the browser-hosted agent bridge (design option C, `docs/agent-bridge-design.md`).

```
MCP client --stdio--> aegistor-mcp (keyless proxy) --ws://127.0.0.1:port, encrypted--> unlocked app tab (bridge core)
```

Zero dependencies. `session.js` and `tab.js` use only WebCrypto and the standard `WebSocket`, so they run in the browser;
`ws.js`, `proxy.js` and `cli.js` are Node-only.

## Run the proxy

Configure the MCP client to start `aegistor-mcp` (`src/cli.js`) with:

| Variable | Meaning |
|---|---|
| `AEGISTOR_PAIR_CODE` | The one-time pairing code the app shows (160 random bits, `XXXX-XXXX-...`). Required. |
| `AEGISTOR_APP_ORIGIN` | The exact origin of the app, for example `https://aegistor.example.com`. Required. |
| `AEGISTOR_PORT` | Loopback port. Random if unset (printed on stderr; the app needs the number). |

stdout carries only JSON-RPC.

## What it guarantees (tested)

- **Only a holder of the pairing code can talk to the tab.** Handshake is mutual: each side proves it knows the code with a
  directional HMAC over fresh nonces from both sides, then derives one AES-256-GCM key per direction (HKDF). A wrong code
  fails on both ends; a proof from one session does not work in another.
- **Replay, reorder, drop, duplicate, tamper, reflect.** Each frame carries a counter that must equal the next expected
  value; the direction is in the key and the AAD. The first bad frame ends the session and nothing works after it.
- **Other local processes and web pages cannot reach the handshake.** The server binds `127.0.0.1`, requires the exact `Host`
  (`127.0.0.1:<port>` or `localhost:<port>`) and the exact `Origin`, so a DNS-rebinding page or another site is refused with
  403 before any handshake. One tab at a time.
- **Five failed pairings lock the proxy until it is restarted.**
- **Narrow WebSocket server.** Masked text frames only, no fragmentation, no extensions, 1 MB cap; anything else closes.
- **Locked means locked.** With no tab connected the proxy answers every request with a JSON-RPC error at once. It never
  queues or retries. If the tab disappears mid-request, pending calls fail immediately; a stalled tab times out.
- **No state in the proxy.** It keeps no vault data and no keys except the pairing code. After the app is unlocked again it
  replays the MCP client's `initialize` so the new bridge session accepts calls; nothing else is remembered.

## What it does not do

- It does not hide the traffic from malware already running as the same user (it can read the pairing code from the
  proxy's environment). A compromised machine is out of scope, as in the design doc.
- The pairing code is a bearer secret for the proxy's lifetime. Treat it like a password; start a new proxy to rotate it.
- Not yet wired into the app: nothing calls `connectTab` yet, there is no pairing screen, and the approval modal is the next
  step. The CSP entry is opt-in (`buildCsp(origin, { loopbackLink: true })`) and is not in the shipped `index.html`.
- Tested in Node against real sockets only. No browser has connected to it yet; Safari and Firefox treat `ws://127.0.0.1`
  from an `https` page differently, and that must be checked before this is claimed to work.
