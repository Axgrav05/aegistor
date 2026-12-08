#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// aegistor-mcp: keyless stdio proxy. Configure your MCP client to run this command with:
//   AEGISTOR_PAIR_CODE   the pairing code the app shows (required)
//   AEGISTOR_APP_ORIGIN  the exact origin of the app, e.g. https://aegistor.example.com (required)
//   AEGISTOR_PORT        loopback port to listen on (optional; random if unset; the app needs this number)
// stdout carries only JSON-RPC. Status goes to stderr.
import { createProxy } from './proxy.js';
import { decodePairingCode, LinkError } from './session.js';

function die(msg) { process.stderr.write(`aegistor-mcp: ${msg}\n`); process.exit(2); }

let secret;
try { secret = decodePairingCode(process.env.AEGISTOR_PAIR_CODE ?? ''); }
catch (e) { die(e instanceof LinkError ? 'AEGISTOR_PAIR_CODE is missing or not a valid pairing code' : String(e)); }

let origin;
try { const u = new URL(process.env.AEGISTOR_APP_ORIGIN ?? ''); if (u.origin === 'null' || u.origin !== (process.env.AEGISTOR_APP_ORIGIN ?? '').replace(/\/$/, '')) throw 0; origin = u.origin; }
catch { die('AEGISTOR_APP_ORIGIN must be the exact app origin, e.g. https://aegistor.example.com'); }

const port = process.env.AEGISTOR_PORT === undefined ? 0 : Number(process.env.AEGISTOR_PORT);
if (!Number.isInteger(port) || port < 0 || port > 65535) die('AEGISTOR_PORT must be 0-65535');

const proxy = createProxy({ secret, allowedOrigin: origin, port, input: process.stdin, output: process.stdout, log: (m) => process.stderr.write(`aegistor-mcp: ${m}\n`) });
const { port: bound, done } = await proxy.start();
process.stderr.write(`aegistor-mcp: listening on 127.0.0.1:${bound}. Enter this port in the app to connect.\n`);
await done;
