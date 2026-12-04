// SPDX-License-Identifier: Apache-2.0
// Sealed inbox for write-only agents. The agent never holds a vault key: it encrypts a proposal to the vault's
// inbox PUBLIC key (ECDH P-256 + HKDF-SHA256 + AES-256-GCM, fresh ephemeral key per message) and signs it with its
// own Ed25519 key. Sealed boxes are anonymous (anyone with the public key can seal), so ATTRIBUTION comes only from the
// inner Ed25519 signature, which the owner verifies against the agent record in the vault. The server never sees
// plaintext and cannot forge a proposal for a connected agent.
// Zero dependencies. Not independently audited.

const TEXT = new TextEncoder();
const DEC = new TextDecoder('utf-8', { fatal: true });
const VERSION = 1;
const CONTEXT = 'aegistor-inbox-v1';
export const MAX_SEALED_BYTES = 8 * 1024;
export const MAX_PLAINTEXT_BYTES = 6 * 1024;
export const MAX_AGE_MS = 30 * 24 * 60 * 60 * 1000;
export const MAX_FUTURE_MS = 5 * 60 * 1000;
export const ALLOWED_TOOLS = Object.freeze(['add_expense']);
const ID_RE = /^[A-Za-z0-9_-]{8,64}$/;
const KEYID_RE = /^[A-Za-z0-9_-]{43}$/;
const B64U_RE = /^[A-Za-z0-9_-]+$/;
const FP_RE = /^[A-Za-z0-9_-]{43}$/;

export class InboxError extends Error {
  /** @param {string} code @param {string} message */
  constructor(code, message) { super(message); this.name = 'InboxError'; this.code = code; }
}
const bad = (code, msg) => { throw new InboxError(code, msg); };

const b64u = (u8) => { let s = ''; for (const b of new Uint8Array(u8)) s += String.fromCharCode(b); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); };
const unb64u = (s) => {
  if (typeof s !== 'string' || !B64U_RE.test(s) || s.length % 4 === 1) throw new Error('b64');
  const bin = atob(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s.length % 4)) % 4));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
};
const isObj = (v) => v !== null && typeof v === 'object' && !Array.isArray(v) && Object.getPrototypeOf(v) === Object.prototype;
const exactKeys = (o, keys) => isObj(o) && Object.keys(o).length === keys.length && keys.every((k) => Object.hasOwn(o, k));

/** Public JWK reduced to its canonical form, or throws. */
function pubJwk(j) {
  if (!isObj(j) || j.kty !== 'EC' || j.crv !== 'P-256' || typeof j.x !== 'string' || typeof j.y !== 'string') bad('BAD_KEY', 'inbox public key must be a P-256 public JWK');
  for (const k of Object.keys(j)) if (!['kty', 'crv', 'x', 'y', 'ext', 'key_ops'].includes(k)) bad('BAD_KEY', 'unexpected key field');
  try { if (unb64u(j.x).length !== 32 || unb64u(j.y).length !== 32) throw new Error('len'); } catch { bad('BAD_KEY', 'inbox public key coordinates are malformed'); }
  return { kty: 'EC', crv: 'P-256', x: j.x, y: j.y };
}

/** Stable fingerprint of an inbox public key (what the owner shows and the agent pins). */
export async function inboxFingerprint(publicJwk) {
  const j = pubJwk(publicJwk);
  return b64u(await crypto.subtle.digest('SHA-256', TEXT.encode(JSON.stringify({ crv: j.crv, kty: j.kty, x: j.x, y: j.y }))));
}

/** New inbox key pair. The private JWK belongs ONLY in the encrypted vault; the public JWK goes to the agent. */
export async function generateInboxKeyPair() {
  const kp = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const pub = await crypto.subtle.exportKey('jwk', kp.publicKey);
  const priv = await crypto.subtle.exportKey('jwk', kp.privateKey);
  const publicJwk = pubJwk(pub);
  return { publicJwk, privateJwk: { ...publicJwk, d: priv.d }, fingerprint: await inboxFingerprint(publicJwk) };
}

async function deriveKey(secretBits, epkRaw, fp) {
  const hk = await crypto.subtle.importKey('raw', secretBits, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: epkRaw, info: TEXT.encode(`${CONTEXT} ${fp}`) },
    hk, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
const rawPoint = (j) => { const x = unb64u(j.x); const y = unb64u(j.y); const r = new Uint8Array(65); r[0] = 4; r.set(x, 1); r.set(y, 33); return r; };
const aadFor = (fp, epkRaw) => TEXT.encode(`${CONTEXT}\n${fp}\n${b64u(epkRaw)}`);

/** Validates a proposal's shape (semantic checks happen in the owner's policy path, not here). */
export function validateProposal(p) {
  if (!exactKeys(p, ['id', 'tool', 'args'])) bad('BAD_PROPOSAL', 'proposal must be {id, tool, args}');
  if (typeof p.id !== 'string' || !ID_RE.test(p.id)) bad('BAD_PROPOSAL', 'proposal id must be 8-64 url-safe characters');
  if (!ALLOWED_TOOLS.includes(p.tool)) bad('BAD_PROPOSAL', 'tool is not allowed through the inbox');
  if (!isObj(p.args)) bad('BAD_PROPOSAL', 'args must be an object');
  return p;
}

/**
 * Agent side. Encrypts and signs a proposal for the vault owner.
 * @param {{recipientPublicJwk:object, proposal:{id:string,tool:string,args:object}, agent:{privateKey:CryptoKey, keyid:string}, now?:number}} o
 * @returns {Promise<string>} sealed JSON text to POST to /v1/inbox
 */
export async function sealProposal(o) {
  const rcpt = pubJwk(o.recipientPublicJwk);
  const fp = await inboxFingerprint(rcpt);
  validateProposal(o.proposal);
  if (typeof o.agent.keyid !== 'string' || !KEYID_RE.test(o.agent.keyid)) bad('BAD_AGENT', 'keyid must be an Ed25519 JWK thumbprint');
  const m = JSON.stringify({ v: VERSION, id: o.proposal.id, tool: o.proposal.tool, args: o.proposal.args, keyid: o.agent.keyid, ts: o.now ?? Date.now(), rcpt: fp });
  const sig = b64u(await crypto.subtle.sign('Ed25519', o.agent.privateKey, TEXT.encode(`${CONTEXT}\n${m}`)));
  const plain = TEXT.encode(JSON.stringify({ m, sig }));
  if (plain.byteLength > MAX_PLAINTEXT_BYTES) bad('TOO_LARGE', 'proposal is too large');

  const eph = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const epkJwk = pubJwk(await crypto.subtle.exportKey('jwk', eph.publicKey));
  const epkRaw = rawPoint(epkJwk);
  const rk = await crypto.subtle.importKey('jwk', { ...rcpt, ext: true }, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const bits = await crypto.subtle.deriveBits({ name: 'ECDH', public: rk }, eph.privateKey, 256);
  const key = await deriveKey(bits, epkRaw, fp);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aadFor(fp, epkRaw) }, key, plain));
  const out = JSON.stringify({ v: VERSION, rcpt: fp, epk: epkJwk.x + '.' + epkJwk.y, iv: b64u(iv), ct: b64u(ct) });
  if (out.length > MAX_SEALED_BYTES) bad('TOO_LARGE', 'sealed proposal is too large');
  return out;
}

/** Cheap structural check the SERVER can run without any key (it only sees ciphertext). Returns true/false. */
export function looksSealed(text) {
  try {
    if (typeof text !== 'string' || text.length > MAX_SEALED_BYTES) return false;
    const o = JSON.parse(text);
    if (!exactKeys(o, ['v', 'rcpt', 'epk', 'iv', 'ct']) || o.v !== VERSION) return false;
    if (typeof o.rcpt !== 'string' || !FP_RE.test(o.rcpt)) return false;
    const [x, y, extra] = String(o.epk).split('.');
    if (extra !== undefined || unb64u(x).length !== 32 || unb64u(y).length !== 32) return false;
    return unb64u(o.iv).length === 12 && unb64u(o.ct).length >= 17;
  } catch { return false; }
}

/**
 * Owner side. Decrypts, then verifies the agent's signature against a key YOU resolve from the vault.
 * Never throws for hostile input: returns {ok:false, reason}.
 * @param {{privateJwk:object, sealed:string, resolveAgent:(keyid:string)=>{publicKey:object}|null|undefined, now?:number}} o
 */
export async function openProposal(o) {
  const fail = (reason) => ({ ok: false, reason });
  try {
    if (!looksSealed(o.sealed)) return fail('malformed');
    const s = JSON.parse(o.sealed);
    const priv = o.privateJwk;
    if (!isObj(priv) || typeof priv.d !== 'string') return fail('malformed');
    const rcpt = pubJwk({ kty: priv.kty, crv: priv.crv, x: priv.x, y: priv.y });
    const fp = await inboxFingerprint(rcpt);
    if (s.rcpt !== fp) return fail('wrong_recipient');
    const [x, y] = s.epk.split('.');
    const epkJwk = { kty: 'EC', crv: 'P-256', x, y };
    const ek = await crypto.subtle.importKey('jwk', { ...epkJwk, ext: true }, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
    const sk = await crypto.subtle.importKey('jwk', { ...rcpt, d: priv.d, ext: true }, { name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
    const bits = await crypto.subtle.deriveBits({ name: 'ECDH', public: ek }, sk, 256);
    const epkRaw = rawPoint(epkJwk);
    const key = await deriveKey(bits, epkRaw, fp);
    let plain;
    try { plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64u(s.iv), additionalData: aadFor(fp, epkRaw) }, key, unb64u(s.ct)); } catch { return fail('undecryptable'); }
    const outer = JSON.parse(DEC.decode(plain));
    if (!exactKeys(outer, ['m', 'sig']) || typeof outer.m !== 'string' || typeof outer.sig !== 'string') return fail('malformed');
    const m = JSON.parse(outer.m);
    if (!exactKeys(m, ['v', 'id', 'tool', 'args', 'keyid', 'ts', 'rcpt']) || m.v !== VERSION || m.rcpt !== fp) return fail('malformed');
    if (typeof m.keyid !== 'string' || !KEYID_RE.test(m.keyid)) return fail('malformed');
    try { validateProposal({ id: m.id, tool: m.tool, args: m.args }); } catch { return fail('malformed'); }
    const now = o.now ?? Date.now();
    if (!Number.isInteger(m.ts) || m.ts > now + MAX_FUTURE_MS || m.ts < now - MAX_AGE_MS) return fail('stale_or_future');
    const rec = o.resolveAgent(m.keyid);
    if (!rec || !isObj(rec.publicKey)) return fail('unknown_agent');
    const vk = await crypto.subtle.importKey('jwk', { kty: 'OKP', crv: 'Ed25519', x: rec.publicKey.x, ext: true }, 'Ed25519', false, ['verify']);
    const okSig = await crypto.subtle.verify('Ed25519', vk, unb64u(outer.sig), TEXT.encode(`${CONTEXT}\n${outer.m}`));
    if (!okSig) return fail('bad_signature');
    return { ok: true, proposal: { id: m.id, tool: m.tool, args: m.args }, keyid: m.keyid, ts: m.ts };
  } catch { return fail('malformed'); }
}
