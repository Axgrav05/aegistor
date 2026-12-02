// SPDX-License-Identifier: Apache-2.0
// @aegistor/crypto-core - WebCrypto-only envelope encryption. No third-party deps.

const subtle = globalThis.crypto?.subtle;
const enc = new TextEncoder();

export const ALG = 'A256GCM';
export const FORMAT_VERSION = 1;
const IV_BYTES = 12;
const TAG_BYTES = 16;
/** NIST SP 800-38D: with random 96-bit IVs, keep invocations per key <= 2^32. */
export const MAX_INVOCATIONS_PER_KEY = 2 ** 32;
/** Cap on the state blob AS ENCRYPTED, i.e. after padding. Plaintext + >=1 pad byte must also fit when padding is on. */
export const MAX_STATE_BYTES = 64 * 1024 * 1024;
const MAX_PAD_BUCKETS = 1024;
export const MAX_FILE_BYTES = 256 * 1024 * 1024;
const MAX_ID_LEN = 256;

/** @typedef {{v:number, alg:string, iv:string, ct:string}} WrappedKey */
/** @typedef {{v:number, alg:string, iv:string, ct:string, pad:0|1}} StateEnvelope */
/** @typedef {{userId:string, epoch:number, rev:number, version:number}} StateAad */
/** @typedef {{userId:string, deviceId:string, epoch:number}} WrapContext  epoch = DEK generation, incremented by rotateDek */
/** @typedef {{userId:string, epoch:number}} FileContext */
/** @typedef {{v:number, alg:string, fileId:string, wrappedKey:{iv:string, ct:string}, iv:string, ct:string}} FileRecord */
/** @typedef {{mode:'pow2', min?:number} | {mode:'fixed', buckets:number[]}} PaddingSpec */

export class CryptoCoreError extends Error {
  /** @param {'INVALID_INPUT'|'AUTH_FAILED'|'SESSION_CLOSED'|'LIMIT_EXCEEDED'|'UNSUPPORTED_FORMAT'|'UNAVAILABLE'} code */
  constructor(code, message) {
    super(message);
    this.name = 'CryptoCoreError';
    this.code = code;
  }
}
const fail = (code, msg) => { throw new CryptoCoreError(code, msg); };

// ---------- encoding ----------
export function b64uEncode(/** @type {Uint8Array} */ bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
const b64uMaxChars = (bytes) => Math.ceil((bytes * 4) / 3) + 4;
/** @param {string} str @param {number} [maxBytes] length cap checked BEFORE any decoding work */
export function b64uDecode(str, maxBytes = MAX_FILE_BYTES + TAG_BYTES) {
  if (typeof str === 'string' && str.length > b64uMaxChars(maxBytes)) fail('INVALID_INPUT', 'base64url input too large');
  if (typeof str !== 'string' || !/^[A-Za-z0-9_-]*$/.test(str) || str.length % 4 === 1) {
    fail('INVALID_INPUT', 'malformed base64url');
  }
  const bin = atob(str.replace(/-/g, '+').replace(/_/g, '/'));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  if (b64uEncode(out) !== str) fail('INVALID_INPUT', 'non-canonical base64url');
  return out;
}

// ---------- validation ----------
function needSubtle() { if (!subtle) fail('UNAVAILABLE', 'WebCrypto unavailable'); }
function checkBytes(x, name, max) {
  if (!(x instanceof Uint8Array)) fail('INVALID_INPUT', `${name} must be a Uint8Array`);
  if (x.length > max) fail('INVALID_INPUT', `${name} too large`);
}
function checkId(x, name) {
  if (typeof x !== 'string' || x.length === 0 || x.length > MAX_ID_LEN) fail('INVALID_INPUT', `${name} must be a non-empty string <= ${MAX_ID_LEN} chars`);
}
function checkUint(x, name) {
  if (!Number.isSafeInteger(x) || x < 0) fail('INVALID_INPUT', `${name} must be a non-negative safe integer`);
}
function checkKey(k, name, usage) {
  if (!k || typeof k !== 'object' || !k.algorithm || k.algorithm.name !== 'AES-GCM' || k.algorithm.length !== 256 || !k.usages?.includes(usage)) {
    fail('INVALID_INPUT', `${name} must be an AES-256-GCM CryptoKey with usage "${usage}"`);
  }
}
function checkStateAad(aad) {
  if (!aad || typeof aad !== 'object') fail('INVALID_INPUT', 'aad required');
  checkId(aad.userId, 'userId'); checkUint(aad.epoch, 'epoch'); checkUint(aad.rev, 'rev'); checkUint(aad.version, 'version');
}
function checkContext(c) {
  if (!c || typeof c !== 'object') fail('INVALID_INPUT', 'context required');
  checkId(c.userId, 'context.userId'); checkId(c.deviceId, 'context.deviceId'); checkUint(c.epoch, 'context.epoch');
}
function checkFileCtx(c) {
  if (!c || typeof c !== 'object') fail('INVALID_INPUT', 'file context {userId, epoch} required');
  checkId(c.userId, 'userId'); checkUint(c.epoch, 'epoch');
}
function checkEnvelopeShape(e, extra = [], maxCtBytes = MAX_STATE_BYTES + TAG_BYTES) {
  if (!e || typeof e !== 'object') fail('INVALID_INPUT', 'envelope must be an object');
  if (e.v !== FORMAT_VERSION) fail('UNSUPPORTED_FORMAT', 'unsupported envelope version');
  if (e.alg !== ALG) fail('UNSUPPORTED_FORMAT', 'unsupported algorithm');
  for (const f of ['iv', 'ct', ...extra]) if (typeof e[f] !== 'string') fail('INVALID_INPUT', `envelope.${f} missing`);
  const iv = b64uDecode(e.iv, IV_BYTES), ct = b64uDecode(e.ct, maxCtBytes);
  if (iv.length !== IV_BYTES) fail('INVALID_INPUT', 'bad iv length');
  if (ct.length < TAG_BYTES) fail('INVALID_INPUT', 'ciphertext too short');
  return { iv, ct };
}

// ---------- invocation counters ----------
/** @type {WeakMap<CryptoKey, {n:number, limit:number}>} */
const counters = new WeakMap();
function consume(key) {
  let c = counters.get(key);
  if (!c) counters.set(key, (c = { n: 0, limit: MAX_INVOCATIONS_PER_KEY }));
  if (c.n >= c.limit) fail('LIMIT_EXCEEDED', 'per-key encryption limit reached; rotate the key');
  c.n++;
}
/** Lower the in-process encryption budget of a key (cannot exceed 2^32). */
export function setInvocationLimit(key, limit) {
  if (!Number.isSafeInteger(limit) || limit < 0 || limit > MAX_INVOCATIONS_PER_KEY) fail('INVALID_INPUT', 'bad limit');
  const c = counters.get(key) ?? { n: 0, limit };
  c.limit = limit; counters.set(key, c);
}

// ---------- AAD (domain separated, JSON array => unambiguous) ----------
const aadBytes = (...parts) => enc.encode(JSON.stringify(parts));

// ---------- primitive helpers ----------
const randomIv = () => globalThis.crypto.getRandomValues(new Uint8Array(IV_BYTES));

async function gcmEncrypt(key, iv, data, aad) {
  consume(key);
  return new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 }, key, data));
}
async function gcmDecrypt(key, iv, ct, aad) {
  try {
    return new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 }, key, ct));
  } catch {
    return fail('AUTH_FAILED', 'authentication failed (tampered data, wrong key, or AAD mismatch)');
  }
}

// ---------- keys ----------
/** New random DEK. Extractable ONLY so it can be wrapped; Sessions hold a non-extractable copy. */
export async function generateDek() {
  needSubtle();
  return subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
}
/** Random KEK (tests / key-creation flows). Non-extractable, wrap/unwrap only. */
export async function generateKek() {
  needSubtle();
  return subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['wrapKey', 'unwrapKey']);
}
/**
 * Import 32 raw KEK bytes (e.g. from Argon2id or hardware) as a non-extractable KEK.
 * Pass {zero:true} to have this function overwrite `raw` with zeros once imported (best effort); otherwise the caller must.
 */
export async function importKek(/** @type {Uint8Array} */ raw, { zero = false } = {}) {
  needSubtle(); checkBytes(raw, 'kek', 32);
  if (raw.length !== 32) fail('INVALID_INPUT', 'KEK must be 32 bytes');
  try {
    return await subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['wrapKey', 'unwrapKey']);
  } finally { if (zero) raw.fill(0); }
}

const dekAad = (c) => aadBytes('aegistor/dek/v2', c.userId, c.deviceId, c.epoch);
/**
 * Wrap DEK under KEK with AES-256-GCM, context (userId, deviceId, epoch) bound as AAD.
 * epoch is the DEK generation: rotateDek returns epoch+1 and the NEW wrapping must use it. Clients must remember the
 * highest epoch they have seen and refuse a wrapping/state at a lower epoch (the server can otherwise replay old ones).
 * Chosen over AES-KW because AES-KW has no AAD input, so a wrapped key could be replayed to another user/device.
 * @returns {Promise<WrappedKey>}
 */
export async function wrapDek(kek, dek, context) {
  needSubtle(); checkKey(kek, 'kek', 'wrapKey'); checkKey(dek, 'dek', 'encrypt'); checkContext(context);
  if (!dek.extractable) fail('INVALID_INPUT', 'dek must be extractable to be wrapped');
  consume(kek);
  const iv = randomIv();
  const ct = new Uint8Array(await subtle.wrapKey('raw', dek, kek, { name: 'AES-GCM', iv, additionalData: dekAad(context), tagLength: 128 }));
  return { v: FORMAT_VERSION, alg: ALG, iv: b64uEncode(iv), ct: b64uEncode(ct) };
}

async function unwrapDekAs(kek, wrapped, context, extractable) {
  needSubtle(); checkKey(kek, 'kek', 'unwrapKey'); checkContext(context);
  const { iv, ct } = checkEnvelopeShape(wrapped, [], 32 + TAG_BYTES);
  try {
    return await subtle.unwrapKey('raw', ct, kek, { name: 'AES-GCM', iv, additionalData: dekAad(context), tagLength: 128 },
      { name: 'AES-GCM' }, extractable, ['encrypt', 'decrypt']);
  } catch {
    return fail('AUTH_FAILED', 'unwrap failed (wrong KEK, tampered key, or context mismatch)');
  }
}
/** Unwrap a DEK (extractable, for rotation/re-wrap flows). Prefer openSession for normal use. */
export const unwrapDek = (kek, wrapped, context) => unwrapDekAs(kek, wrapped, context, true);

// ---------- padding ----------
const DEFAULT_PAD = { mode: 'pow2', min: 256 };
function bucketFor(minLen, spec) {
  if (spec.mode === 'pow2') {
    const min = spec.min ?? 256;
    if (!Number.isSafeInteger(min) || min < 1 || min > MAX_STATE_BYTES) fail('INVALID_INPUT', 'bad padding min');
    let b = min; while (b < minLen) b *= 2;
    if (b > MAX_STATE_BYTES) fail('INVALID_INPUT', 'padded size exceeds MAX_STATE_BYTES');
    return b;
  }
  if (spec.mode === 'fixed') {
    const bs = spec.buckets;
    if (!Array.isArray(bs) || bs.length === 0 || bs.length > MAX_PAD_BUCKETS || !bs.every(Number.isSafeInteger) || bs.some((b) => b < 1 || b > MAX_STATE_BYTES)) fail('INVALID_INPUT', 'bad padding buckets');
    const b = [...bs].sort((x, y) => x - y).find((x) => x >= minLen);
    if (b === undefined) fail('INVALID_INPUT', 'plaintext exceeds largest padding bucket');
    return b;
  }
  return fail('INVALID_INPUT', 'unknown padding mode');
}
/** ISO/IEC 7816-4 style: data || 0x80 || 0x00* up to bucket size. Always adds >= 1 byte. */
export function pad(bytes, spec = DEFAULT_PAD) {
  checkBytes(bytes, 'plaintext', MAX_STATE_BYTES);
  if (!spec || typeof spec !== 'object') fail('INVALID_INPUT', 'bad padding spec');
  const size = bucketFor(bytes.length + 1, spec); // rejects (before allocating) anything whose padded size > MAX_STATE_BYTES
  const out = new Uint8Array(size);
  out.set(bytes); out[bytes.length] = 0x80;
  return out;
}
export function unpad(padded) {
  checkBytes(padded, 'padded', MAX_STATE_BYTES);
  let i = padded.length - 1;
  while (i >= 0 && padded[i] === 0) i--;
  if (i < 0 || padded[i] !== 0x80) fail('AUTH_FAILED', 'invalid padding');
  return padded.slice(0, i);
}

// ---------- state envelope ----------
const stateAad = (a, padFlag) => aadBytes('aegistor/state/v2', a.userId, a.epoch, a.rev, a.version, padFlag);

/**
 * @param {CryptoKey} dek
 * @param {Uint8Array} plaintext
 * @param {StateAad & {padding?: PaddingSpec|false}} opts  padding: omit/false = none; spec = pad to bucket
 * @returns {Promise<StateEnvelope>}
 */
export async function encryptState(dek, plaintext, opts) {
  needSubtle(); checkKey(dek, 'dek', 'encrypt'); checkBytes(plaintext, 'plaintext', MAX_STATE_BYTES); checkStateAad(opts);
  const padFlag = opts.padding ? 1 : 0;
  const data = padFlag ? pad(plaintext, opts.padding === true ? DEFAULT_PAD : opts.padding) : plaintext;
  const iv = randomIv();
  let ct;
  try { ct = await gcmEncrypt(dek, iv, data, stateAad(opts, padFlag)); } finally { if (padFlag) data.fill(0); }
  return { v: FORMAT_VERSION, alg: ALG, iv: b64uEncode(iv), ct: b64uEncode(ct), pad: padFlag };
}

/** @returns {Promise<Uint8Array>} @throws CryptoCoreError AUTH_FAILED on any tamper / AAD mismatch */
export async function decryptState(dek, envelope, aad) {
  needSubtle(); checkKey(dek, 'dek', 'decrypt'); checkStateAad(aad);
  const { iv, ct } = checkEnvelopeShape(envelope, []);
  if (envelope.pad !== 0 && envelope.pad !== 1) fail('INVALID_INPUT', 'envelope.pad must be 0 or 1');
  const data = await gcmDecrypt(dek, iv, ct, stateAad(aad, envelope.pad));
  if (envelope.pad === 1) { try { return unpad(data); } finally { data.fill(0); } }
  return data;
}

// ---------- per-file keys ----------
// The file-key wrap carries (userId, epoch, fileId); the body is bound to (userId, fileId) and, via its file key, to the epoch.
// (Body AAD has no epoch so rotateDek can re-wrap keys without re-encrypting bodies.)
const fileKeyAad = (userId, epoch, id) => aadBytes('aegistor/filekey/v2', userId, epoch, id);
const fileBodyAad = (userId, id) => aadBytes('aegistor/file/v2', userId, id);

/** Fresh random file key per call; wrapped under the DEK with userId, epoch and fileId as AAD. @returns {Promise<FileRecord>} */
export async function encryptFile(dek, bytes, { fileId, userId, epoch } = {}) {
  needSubtle(); checkKey(dek, 'dek', 'encrypt'); checkBytes(bytes, 'file', MAX_FILE_BYTES); checkId(fileId, 'fileId'); checkFileCtx({ userId, epoch });
  const fk = await subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt']);
  const raw = new Uint8Array(await subtle.exportKey('raw', fk));
  try {
    const wIv = randomIv();
    const wCt = await gcmEncrypt(dek, wIv, raw, fileKeyAad(userId, epoch, fileId));
    const iv = randomIv();
    const ct = await gcmEncrypt(fk, iv, bytes, fileBodyAad(userId, fileId));
    return { v: FORMAT_VERSION, alg: ALG, fileId, wrappedKey: { iv: b64uEncode(wIv), ct: b64uEncode(wCt) }, iv: b64uEncode(iv), ct: b64uEncode(ct) };
  } finally { raw.fill(0); }
}

async function unwrapFileKey(dek, rec, userId, epoch) {
  const wk = rec?.wrappedKey;
  if (!wk || typeof wk !== 'object') fail('INVALID_INPUT', 'wrappedKey missing');
  const iv = b64uDecode(wk.iv, IV_BYTES), ct = b64uDecode(wk.ct, 32 + TAG_BYTES);
  if (iv.length !== IV_BYTES || ct.length !== 32 + TAG_BYTES) fail('INVALID_INPUT', 'bad wrappedKey');
  return gcmDecrypt(dek, iv, ct, fileKeyAad(userId, epoch, rec.fileId));
}

/** @param {FileContext} ctx the caller's own userId/epoch (never read from the record). @returns {Promise<Uint8Array>} */
export async function decryptFile(dek, record, ctx) {
  needSubtle(); checkKey(dek, 'dek', 'decrypt'); checkFileCtx(ctx);
  if (!record || typeof record !== 'object') fail('INVALID_INPUT', 'record required');
  checkId(record.fileId, 'fileId');
  const { iv, ct } = checkEnvelopeShape(record, [], MAX_FILE_BYTES + TAG_BYTES);
  const raw = await unwrapFileKey(dek, record, ctx.userId, ctx.epoch);
  try {
    const fk = await subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['decrypt']);
    return await gcmDecrypt(fk, iv, ct, fileBodyAad(ctx.userId, record.fileId));
  } finally { raw.fill(0); }
}

// ---------- rotation ----------
/**
 * Re-encrypt state under newDek and re-wrap ONLY per-file keys. File bodies (iv, ct) are returned untouched.
 * The result is at epoch = aad.epoch + 1 (newAad, if given, must say exactly that and keep userId). The caller MUST
 * wrap newDek with wrapDek(..., {epoch: result.epoch}) and persist the new epoch; clients must reject anything older.
 * @param {{oldDek:CryptoKey,newDek:CryptoKey,stateEnvelope:StateEnvelope,aad:StateAad,newAad?:StateAad,padding?:PaddingSpec,fileRecords?:FileRecord[]}} p
 */
export async function rotateDek({ oldDek, newDek, stateEnvelope, aad, newAad, padding, fileRecords = [] }) {
  checkKey(oldDek, 'oldDek', 'decrypt'); checkKey(newDek, 'newDek', 'encrypt');
  if (oldDek === newDek) fail('INVALID_INPUT', 'newDek must differ from oldDek');
  if (!Array.isArray(fileRecords)) fail('INVALID_INPUT', 'fileRecords must be an array');
  // Everything is computed before returning: all-or-nothing, caller swaps atomically.
  const plain = await decryptState(oldDek, stateEnvelope, aad);
  const epoch = aad.epoch + 1;
  const na = newAad ?? { ...aad, epoch };
  checkStateAad(na);
  if (na.userId !== aad.userId || na.epoch !== epoch) fail('INVALID_INPUT', 'newAad must keep userId and set epoch = aad.epoch + 1');
  let newState;
  try { newState = await encryptState(newDek, plain, { ...na, padding: stateEnvelope.pad ? (padding ?? DEFAULT_PAD) : false }); } finally { plain.fill(0); }
  const newFiles = [];
  for (const rec of fileRecords) {
    checkId(rec?.fileId, 'fileId');
    const raw = await unwrapFileKey(oldDek, rec, aad.userId, aad.epoch);
    try {
      const iv = randomIv();
      const ct = await gcmEncrypt(newDek, iv, raw, fileKeyAad(aad.userId, epoch, rec.fileId));
      newFiles.push({ ...rec, wrappedKey: { iv: b64uEncode(iv), ct: b64uEncode(ct) } });
    } finally { raw.fill(0); }
  }
  return { stateEnvelope: newState, fileRecords: newFiles, epoch };
}

// ---------- session ----------
export class Session {
  #dek; #userId; #epoch;
  constructor(dek, userId, token, epoch = 0) {
    if (token !== SESSION_TOKEN) fail('INVALID_INPUT', 'use openSession()');
    this.#dek = dek; this.#userId = userId; this.#epoch = epoch;
  }
  get epoch() { return this.#epoch; }
  get closed() { return this.#dek === null; }
  #key() { if (this.#dek === null) fail('SESSION_CLOSED', 'session is closed'); return this.#dek; }
  #aad(o) {
    const a = { ...o, userId: o?.userId ?? this.#userId, epoch: o?.epoch ?? this.#epoch };
    if (a.userId !== this.#userId) fail('INVALID_INPUT', 'userId does not match session context');
    if (a.epoch !== this.#epoch) fail('INVALID_INPUT', 'epoch does not match session context');
    return a;
  }
  async encryptState(plaintext, opts) { const k = this.#key(); return encryptState(k, plaintext, this.#aad(opts)); }
  async decryptState(envelope, aad) { const k = this.#key(); return decryptState(k, envelope, this.#aad(aad)); }
  async encryptFile(bytes, opts) { const k = this.#key(); return encryptFile(k, bytes, { fileId: opts?.fileId, ...this.#aad({}) }); }
  async decryptFile(record) { const k = this.#key(); const { userId, epoch } = this.#aad({}); return decryptFile(k, record, { userId, epoch }); }
  /** Drops the key reference; every later call throws SESSION_CLOSED. JS cannot guarantee the key material is wiped from memory. */
  close() { this.#dek = null; }
}
const SESSION_TOKEN = Symbol('session');

/** Unwrap DEK straight into a non-extractable CryptoKey (raw bytes never enter JS heap). */
export async function openSession(wrappedDek, kek, context) {
  const dek = await unwrapDekAs(kek, wrappedDek, context, false);
  return new Session(dek, context.userId, SESSION_TOKEN, context.epoch);
}

/**
 * Build the `openEnvelope` callback for @aegistor/sync-client. It authenticates (AES-GCM) the state envelope
 * with the server-claimed rev in the AAD and returns that rev only if authentication succeeds, so a server that
 * lies about the rev (or replays an older envelope under a newer rev header) is rejected, even on first use.
 * `epoch` may be a number or a list of acceptable epochs (e.g. across a DEK rotation); the first that authenticates wins.
 * Plaintext is zeroed and never returned. No dependency on sync-client: it is just a function.
 * @param {CryptoKey|{decryptState:Function}} source DEK, or a Session
 * @param {{userId:string, version?:number, epoch:number|number[]}} ctx
 * @returns {(envelope:StateEnvelope, claimedRev:number) => Promise<{rev:number, epoch:number}>}
 */
export function createEnvelopeOpener(source, { userId, version = FORMAT_VERSION, epoch } = {}) {
  const epochs = Array.isArray(epoch) ? epoch : [epoch];
  if (!epochs.length) fail('INVALID_INPUT', 'epoch required');
  return async (envelope, claimedRev) => {
    checkUint(claimedRev, 'rev');
    let last;
    for (const e of epochs) {
      const aad = { userId, epoch: e, rev: claimedRev, version };
      try {
        const plain = await (typeof source.decryptState === 'function' ? source.decryptState(envelope, aad) : decryptState(source, envelope, aad));
        plain.fill(0);
        return { rev: claimedRev, epoch: e };
      } catch (err) { last = err; }
    }
    throw last;
  };
}
