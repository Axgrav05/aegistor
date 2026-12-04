# @aegistor/installer

Dependency-free Node CLI that deploys your own Aegistor instance to Cloudflare using the `wrangler` CLI (run through `npx`).
**It has never been run against a real Cloudflare account.** Tests use mocked commands, fs, prompts, clock and randomness.

## Usage
```
node apps/installer/bin/aegistor-install.js --name myvault          # dry run (default): prints plan + commands only
node apps/installer/bin/aegistor-install.js --run --name myvault    # execute (asks for confirmations)
node apps/installer/bin/aegistor-install.js --run --yes --name myvault   # non-interactive (--name required)
```
Flags: `--run`, `--dry-run` (default), `--yes`, `--name`, `--database-id <uuid>` (reuse a D1 database), `--print-token` (print a raw admin token instead of a pairing link), `--help`.
`npm test` runs `node --test "test/*.test.js"`.

## Steps
1. Preflight: Node >= 22, `npx wrangler --version`, `npx wrangler whoami` (else prints `wrangler login` instructions and stops).
2. Name prompt + hostname warning. Passkeys are bound to the hostname; renaming the Worker, changing your workers.dev subdomain
   or moving domains strands existing passkeys (the recovery key still works). Pick a stable name.
3. `npm run build` in apps/web.
4. `wrangler d1 create <name>-db`, capture the id, apply the worker's `D1_SCHEMA` with `d1 execute --remote --command` (the schema collapsed to one line; `--file` is avoided because wrangler's file upload failed with "fetch failed" on some networks).
5. Write `apps/worker/wrangler.toml` (assets, D1 binding, vars; no secrets). Never overwrites without confirmation; `--yes` always refuses.
6. Generate `TOKEN_SECRETS` (`{"k1": <32 random bytes base64url>}`) and set it with `wrangler secret put` **via stdin**.
7. `wrangler deploy`.
8. Default: mint a 5 minute admin token (never printed), call `POST <url>/v1/pair` on the new deployment (retries a few times while it goes
   live) and print ONE pairing link `<url>/#pair=<code>` (valid 60 min, works once, read/write API access only, carries no encryption keys),
   THEN a separate admin token (role `user`, kid `k1`, 23 h; no shorter admin lifetime exists, the verifier cap is 24 h) labelled as the
   token needed for "Add a device"; store it in a password manager. Both go through the one-shot `secretOut` channel.
   With `--print-token`: token only (the previous behaviour): one admin token printed ONCE, no pairing link, no network call. Link/code/tokens are never written to disk or logs and cannot
   be recovered. To rotate: re-run the installer (new secret, redeploy); this invalidates all old tokens.
9. Print the URL and next steps (open it, onboard, save the recovery key offline).

## Safety
- All output passes through a redactor holding the secret, the JSON value and the token. The token is emitted only through a
  separate one-shot channel. Secrets are never in argv, env, files or logs.
- On failure it prints the last 25 lines of the failing command's output (stdout+stderr, ANSI stripped, secrets redacted), a hint for known issues (`fetch failed`, `No such module "node:`, `Authentication error`), the failing step, exactly what was created, how to resume (`--name`, `--database-id`) and manual cleanup commands.
- `apps/worker/wrangler.toml` should be gitignored (add the line to the repo `.gitignore`; the installer does not edit it).

## Unverified assumptions (real wrangler)
D1 id is parsed as the first UUID in `d1 create` output; the URL as the first `https://*.workers.dev` in `deploy` output;
"not logged in" detection matches the `whoami` text; `secret put` before the first `deploy` is accepted by wrangler for a
not-yet-existing Worker (if not, deploy first, then re-run with the same name); `d1 execute <name>` resolves without a toml.
Windows is untested (`npx` is spawned without a shell).
