// SPDX-License-Identifier: Apache-2.0
// Authenticated, encrypted, strictly-ordered channel between the aegistor-mcp proxy and the unlocked app tab.
// WebCrypto only, so the same file runs in Node (proxy) and in the browser (tab).
//
// Trust model: both sides hold a one-time pairing secret K0 (160 random bits, shown by the app and typed into the proxy's
// environment). K0 is high-entropy, so a handshake transcript gives an eavesdropper nothing to guess offline. The
// handshake proves both sides know K0 (directional HMAC proofs, fresh nonces from each side), then derives one AES-GCM key
// per direction. Every frame carries a counter that must equal the next expected value, so replayed, dropped, duplicated
// or reordered frames are rejected, and the first failure kills the session.

const ENC = new TextEncoder();
const DEC = new TextDecoder('utf-8', { fatal: true });
const LABEL = 'aegistor-link-v1';
const SECRET_BYTES = 20;
const NONCE_BYTES = 16;
const ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ'; // Crockford base32: no I, L, O, U
export const MAX_PLAINTEXT_BYTES = 1024 * 1024;

export class LinkError extends Error {
  constructor(code, message) { super(message ?? code); this.name = 'LinkError'; this.code = code; }
}
const fail = (code, message) => { throw new LinkError(code, message); };

export function b64u(u8) {
  let s = '';
  for (let i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode(...u8.subarray(i, i + 0x8000));
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
export function unb64u(s) {
  if (typeof s !== 'string' || !/^[A-Za-z0-9_-]*$/.test(s) || s.length % 4 === 1) fail('BAD_ENCODING');
  const bin = atob(s.replace(/-/g, '+').replace(/_/g, '/'));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** A fresh pairing secret and its display form (8 groups of 4 characters). */
export function generatePairingSecret() {
  const bytes = crypto.getRandomValues(new Uint8Array(SECRET_BYTES));
  return { bytes, code: encodePairingCode(bytes) };
}

export function encodePairingCode(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length !== SECRET_BYTES) fail('BAD_SECRET');
  let bits = 0, acc = 0, out = '';
  for (const b of bytes) {
    acc = (acc << 8) | b; bits += 8;
    while (bits >= 5) { out += ALPHABET[(acc >>> (bits - 5)) & 31]; bits -= 5; }
    acc &= (1 << bits) - 1;
  }
  return out.match(/.{4}/g).join('-');
}

/** Accepts upper or lower case, ignores dashes and spaces. Anything else, or the wrong length, throws. */
export function decodePairingCode(code) {
  if (typeof code !== 'string' || code.length > 64) fail('BAD_SECRET');
  const s = code.toUpperCase().replace(/[-\s]/g, '');
  if (s.length !== (SECRET_BYTES * 8) / 5) fail('BAD_SECRET');
  const out = new Uint8Array(SECRET_BYTES);
  let bits = 0, acc = 0, n = 0;
  for (const ch of s) {
    const v = ALPHABET.indexOf(ch);
    if (v < 0) fail('BAD_SECRET');
    acc = (acc << 5) | v; bits += 5;
    if (bits >= 8) { out[n++] = (acc >>> (bits - 8)) & 255; bits -= 8; acc &= (1 << bits) - 1; }
  }
  return out;
}

const hmacKey = (k0) => crypto.subtle.importKey('raw', k0, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
const proofData = (role, tn, pn) => ENC.encode(`${LABEL} ${role}\n${b64u(tn)}\n${b64u(pn)}`);
const mac = async (k0, role, tn, pn) => new Uint8Array(await crypto.subtle.sign('HMAC', await hmacKey(k0), proofData(role, tn, pn)));
const macOk = async (k0, role, tn, pn, sig) => crypto.subtle.verify('HMAC', await hmacKey(k0), sig, proofData(role, tn, pn));

async function directionKey(k0, tn, pn, dir) {
  const base = await crypto.subtle.importKey('raw', k0, 'HKDF', false, ['deriveKey']);
  const salt = new Uint8Array(tn.length + pn.length); salt.set(tn); salt.set(pn, tn.length);
  return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt, info: ENC.encode(`${LABEL} ${dir}`) },
    base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

const seqBytes = (n) => { const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, BigInt(n)); return b; };
const ivFor = (n) => { const b = new Uint8Array(12); b.set(seqBytes(n), 4); return b; };

async function makeSession(k0, tn, pn, role) {
  const [kTab, kProxy] = await Promise.all([directionKey(k0, tn, pn, 'tab->proxy'), directionKey(k0, tn, pn, 'proxy->tab')]);
  const sendKey = role === 'tab' ? kTab : kProxy;
  const recvKey = role === 'tab' ? kProxy : kTab;
  const sendDir = role === 'tab' ? 'tab->proxy' : 'proxy->tab';
  const recvDir = role === 'tab' ? 'proxy->tab' : 'tab->proxy';
  let sendSeq = 0, recvSeq = 0, dead = false;
  const aad = (dir, n) => { const a = new Uint8Array(LABEL.length + dir.length + 10); a.set(ENC.encode(`${LABEL} ${dir} `)); a.set(seqBytes(n), a.length - 8); return a; };
  const kill = (code) => { dead = true; throw new LinkError(code); };
  return {
    get dead() { return dead; },
    /** @param {unknown} obj JSON-serialisable @returns {Promise<string>} one text frame */
    async seal(obj) {
      if (dead) fail('SESSION_DEAD');
      const pt = ENC.encode(JSON.stringify(obj));
      if (pt.length > MAX_PLAINTEXT_BYTES) fail('TOO_LARGE');
      if (sendSeq >= Number.MAX_SAFE_INTEGER) kill('SEQ_EXHAUSTED');
      const n = sendSeq++;
      const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: ivFor(n), additionalData: aad(sendDir, n) }, sendKey, pt));
      const out = new Uint8Array(8 + ct.length); out.set(seqBytes(n)); out.set(ct, 8);
      return b64u(out);
    },
    /** @param {string} frame @returns {Promise<any>} the parsed JSON. Any failure ends the session. */
    async open(frame) {
      if (dead) fail('SESSION_DEAD');
      let raw;
      try { raw = unb64u(frame); } catch { kill('BAD_FRAME'); }
      if (raw.length < 8 + 16 || raw.length > MAX_PLAINTEXT_BYTES + 8 + 16) kill('BAD_FRAME');
      const n = Number(new DataView(raw.buffer, raw.byteOffset, 8).getBigUint64(0));
      if (!Number.isSafeInteger(n) || n !== recvSeq) kill('REPLAY_OR_REORDER');
      let pt;
      try {
        pt = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: ivFor(n), additionalData: aad(recvDir, n) }, recvKey, raw.subarray(8)));
      } catch { kill('BAD_TAG'); }
      recvSeq++;
      try { return JSON.parse(DEC.decode(pt)); } catch { kill('BAD_JSON'); }
    },
  };
}

const rand = () => crypto.getRandomValues(new Uint8Array(NONCE_BYTES));
const need = (cond, code) => { if (!cond) fail(code); };
const nonceOf = (s) => { const b = unb64u(s); need(b.length === NONCE_BYTES, 'BAD_HANDSHAKE'); return b; };

// Handshake. Messages are plain JSON objects (the transport sends them as text before the session exists).
// tab:   hello = tabHello();                          -> send hello.msg
// proxy: ch = await proxyChallenge(k0, hello.msg);     -> send ch.msg
// tab:   fin = await tabFinish(k0, hello.tn, ch.msg);  -> send fin.msg, use fin.session
// proxy: session = await proxyFinish(k0, ch, fin.msg)

export function tabHello() {
  const tn = rand();
  return { tn, msg: { t: 'hello', v: 1, n: b64u(tn) } };
}

export async function proxyChallenge(k0, hello) {
  need(hello && hello.t === 'hello' && hello.v === 1, 'BAD_HANDSHAKE');
  const tn = nonceOf(hello.n);
  const pn = rand();
  return { tn, pn, msg: { t: 'challenge', n: b64u(pn), p: b64u(await mac(k0, 'proxy', tn, pn)) } };
}

export async function tabFinish(k0, tn, challenge) {
  need(challenge && challenge.t === 'challenge', 'BAD_HANDSHAKE');
  const pn = nonceOf(challenge.n);
  need(await macOk(k0, 'proxy', tn, pn, unb64u(challenge.p)), 'BAD_PROOF');
  return { msg: { t: 'proof', p: b64u(await mac(k0, 'tab', tn, pn)) }, session: await makeSession(k0, tn, pn, 'tab') };
}

export async function proxyFinish(k0, ch, proof) {
  need(proof && proof.t === 'proof', 'BAD_HANDSHAKE');
  need(await macOk(k0, 'tab', ch.tn, ch.pn, unb64u(proof.p)), 'BAD_PROOF');
  return makeSession(k0, ch.tn, ch.pn, 'proxy');
}
