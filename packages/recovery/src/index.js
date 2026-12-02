// SPDX-License-Identifier: Apache-2.0
/**
 * @aegistor/recovery: recovery key (Crockford base32 + checksum), KEK derivation,
 * pluggable passphrase KDF, printable recovery sheet. WebCrypto only.
 */

const enc = new TextEncoder();
const ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
const KEY_BYTES = 32;
const CHECK_BYTES = 3;
const GROUP = 8;
const ENCODED_CHARS = ((KEY_BYTES + CHECK_BYTES) * 8) / 5; // 56, exact, no padding
const CHECK_DOMAIN = 'aegistor/recovery/checksum/v1';
const KEK_DOMAIN = 'aegistor/recovery/kek/v1';

export const DEFAULT_PBKDF2_ITERATIONS = 600000;
export const MIN_PBKDF2_ITERATIONS = 600000;
export const DEFAULT_MIN_PASSPHRASE_LENGTH = 12;
/** DoS caps on stored (attacker-influenced) KDF params. */
export const MAX_PBKDF2_ITERATIONS = 10_000_000;
export const MAX_SALT_BYTES = 64;
const MIN_SALT_BYTES = 16;
const MAX_PASSPHRASE_CHARS = 4096;

export class RecoveryError extends Error {
  /** @param {string} code @param {string} message */
  constructor(code, message) {
    super(message);
    this.name = 'RecoveryError';
    this.code = code;
  }
}

/** @param {unknown} v @param {string} what */
function assertBytes(v, what) {
  if (!(v instanceof Uint8Array)) throw new RecoveryError('INVALID_INPUT', `${what} must be a Uint8Array`);
}

/** Constant-time equality for equal-purpose byte arrays. */
function ctEqual(a, b) {
  let d = a.length ^ b.length;
  const n = Math.max(a.length, b.length);
  for (let i = 0; i < n; i++) d |= (a[i] ?? 0) ^ (b[i] ?? 0);
  return d === 0;
}

function b32encode(bytes) {
  let bits = 0, acc = 0, out = '';
  for (const b of bytes) {
    acc = (acc << 8) | b;
    bits += 8;
    while (bits >= 5) { out += ALPHABET[(acc >>> (bits - 5)) & 31]; bits -= 5; }
    acc &= (1 << bits) - 1;
  }
  if (bits > 0) out += ALPHABET[(acc << (5 - bits)) & 31];
  return out;
}

function b32decode(str) {
  const out = new Uint8Array((str.length * 5) >> 3);
  let bits = 0, acc = 0, i = 0;
  for (const ch of str) {
    acc = (acc << 5) | ALPHABET.indexOf(ch);
    bits += 5;
    if (bits >= 8) { out[i++] = (acc >>> (bits - 8)) & 255; bits -= 8; }
    acc &= (1 << bits) - 1;
  }
  return out;
}

async function checksum(key) {
  const dom = enc.encode(CHECK_DOMAIN);
  const input = new Uint8Array(dom.length + key.length);
  input.set(dom); input.set(key, dom.length);
  try {
    const d = new Uint8Array(await crypto.subtle.digest('SHA-256', input));
    return d.slice(0, CHECK_BYTES);
  } finally { input.fill(0); }
}

// ---- strict base64url (canonical only; used to keep KDF params JSON-safe) ----
function b64uEncode(bytes) {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function b64uDecode(str, maxBytes) {
  if (typeof str !== 'string' || str.length > Math.ceil((maxBytes * 4) / 3) + 4 || !/^[A-Za-z0-9_-]*$/.test(str) || str.length % 4 === 1) {
    throw new RecoveryError('INVALID_INPUT', 'malformed base64url');
  }
  const bin = atob(str.replace(/-/g, '+').replace(/_/g, '/'));
  const out = Uint8Array.from(bin, (c) => c.charCodeAt(0));
  if (b64uEncode(out) !== str) throw new RecoveryError('INVALID_INPUT', 'non-canonical base64url');
  return out;
}

/** Grapheme-cluster count (after NFKC). Falls back to non-combining code points if Intl.Segmenter is unavailable. */
function graphemeLength(s) {
  if (typeof Intl !== 'undefined' && typeof Intl.Segmenter === 'function') {
    let n = 0;
    for (const _ of new Intl.Segmenter(undefined, { granularity: 'grapheme' }).segment(s)) n++;
    return n;
  }
  return [...s.replace(/\p{M}/gu, '')].length;
}

function group(s) {
  return s.match(new RegExp(`.{1,${GROUP}}`, 'g')).join('-');
}

/**
 * Generate a fresh 256-bit recovery key.
 * @returns {Promise<{bytes: Uint8Array, text: string}>} text is 7 groups of 8 chars (key + 24-bit checksum)
 */
export async function generateRecoveryKey() {
  const bytes = crypto.getRandomValues(new Uint8Array(KEY_BYTES));
  return { bytes, text: await encodeRecoveryKey(bytes) };
}

/** @param {Uint8Array} bytes 32-byte key @returns {Promise<string>} */
export async function encodeRecoveryKey(bytes) {
  assertBytes(bytes, 'recovery key');
  if (bytes.length !== KEY_BYTES) throw new RecoveryError('BAD_LENGTH', 'recovery key must be 32 bytes');
  const full = new Uint8Array(KEY_BYTES + CHECK_BYTES);
  full.set(bytes);
  full.set(await checksum(bytes), KEY_BYTES);
  return group(b32encode(full));
}

/**
 * Parse a user-typed recovery key. Tolerates case, whitespace, hyphens, and
 * Crockford confusables (O->0, I/L->1). Throws RecoveryError with code
 * INVALID_INPUT | BAD_LENGTH | BAD_CHARACTER | BAD_CHECKSUM.
 * @param {string} str @returns {Promise<Uint8Array>}
 */
export async function parseRecoveryKey(str) {
  if (typeof str !== 'string') throw new RecoveryError('INVALID_INPUT', 'recovery key must be a string');
  const s = str.normalize('NFKC').replace(/[\s\-_]/g, '').toUpperCase()
    .replace(/O/g, '0').replace(/[IL]/g, '1');
  if (s.length !== ENCODED_CHARS) throw new RecoveryError('BAD_LENGTH', 'recovery key has the wrong length');
  for (const ch of s) {
    if (!ALPHABET.includes(ch)) throw new RecoveryError('BAD_CHARACTER', 'recovery key contains an invalid character');
  }
  const full = b32decode(s);
  const key = full.slice(0, KEY_BYTES);
  try {
    if (!ctEqual(full.slice(KEY_BYTES), await checksum(key))) {
      key.fill(0);
      throw new RecoveryError('BAD_CHECKSUM', 'recovery key checksum mismatch (typo?)');
    }
    return key;
  } finally { full.fill(0); }
}

/**
 * HKDF-SHA256 -> 32-byte KEK. Input is already high entropy, so no stretching.
 * @param {Uint8Array} bytes 32-byte recovery key
 * @param {{salt?: Uint8Array, info?: string}} [opts] salt: optional per-vault salt; info: extra context appended to the domain string
 * @returns {Promise<Uint8Array>}
 */
export async function kekFromRecoveryKey(bytes, opts = {}) {
  assertBytes(bytes, 'recovery key');
  if (bytes.length !== KEY_BYTES) throw new RecoveryError('BAD_LENGTH', 'recovery key must be 32 bytes');
  const salt = opts.salt ?? new Uint8Array(0);
  assertBytes(salt, 'salt');
  if (opts.info !== undefined && typeof opts.info !== 'string') throw new RecoveryError('INVALID_INPUT', 'info must be a string');
  // info:'' is "present" and differs from no info
  const info = enc.encode(opts.info !== undefined ? `${KEK_DOMAIN}|${opts.info}` : KEK_DOMAIN);
  const k = await crypto.subtle.importKey('raw', bytes, 'HKDF', false, ['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info }, k, 256));
}

/**
 * @typedef {{kdf: string, salt: Uint8Array, iterations?: number, [k: string]: unknown}} KdfParams  (impl-facing: salt is bytes)
 * @typedef {{
 *   defaultParams(): KdfParams,
 *   validateParams(p: KdfParams): void,
 *   derive(passphraseBytes: Uint8Array, p: KdfParams): Promise<Uint8Array>
 * }} KdfImpl  derive must return exactly 32 bytes.
 */

/** @type {KdfImpl} */
export const pbkdf2Sha256 = {
  defaultParams() {
    return { kdf: 'pbkdf2-sha256', iterations: DEFAULT_PBKDF2_ITERATIONS, salt: crypto.getRandomValues(new Uint8Array(16)) };
  },
  validateParams(p) {
    if (!Number.isInteger(p.iterations) || p.iterations < MIN_PBKDF2_ITERATIONS || p.iterations > MAX_PBKDF2_ITERATIONS) {
      throw new RecoveryError('WEAK_KDF_PARAMS', `iterations must be an integer in [${MIN_PBKDF2_ITERATIONS}, ${MAX_PBKDF2_ITERATIONS}]`);
    }
    if (!(p.salt instanceof Uint8Array) || p.salt.length < MIN_SALT_BYTES || p.salt.length > MAX_SALT_BYTES) {
      throw new RecoveryError('WEAK_KDF_PARAMS', `salt must be ${MIN_SALT_BYTES}..${MAX_SALT_BYTES} bytes`);
    }
  },
  async derive(pw, p) {
    const k = await crypto.subtle.importKey('raw', pw, 'PBKDF2', false, ['deriveBits']);
    return new Uint8Array(await crypto.subtle.deriveBits(
      { name: 'PBKDF2', hash: 'SHA-256', salt: p.salt, iterations: p.iterations }, k, 256));
  },
};

/**
 * KDF registry. HOOK: an Argon2id WASM implementation plugs in here later:
 *   registerKdf('argon2id', { defaultParams, validateParams, derive })
 * with params like {kdf:'argon2id', salt, memoryKiB, iterations, parallelism}.
 * Stored params name the KDF, so old PBKDF2 vaults stay readable after migration.
 */
const registry = new Map([['pbkdf2-sha256', pbkdf2Sha256]]);

/** @param {string} name @param {KdfImpl} impl */
export function registerKdf(name, impl) {
  if (typeof name !== 'string' || !name) throw new RecoveryError('INVALID_INPUT', 'kdf name required');
  for (const f of ['defaultParams', 'validateParams', 'derive']) {
    if (typeof impl?.[f] !== 'function') throw new RecoveryError('INVALID_INPUT', `kdf impl missing ${f}`);
  }
  registry.set(name, impl);
}

/**
 * Derive a KEK from a passphrase. Pass `params` (as previously returned) to
 * re-derive; omit to create fresh params (random salt). Persist the returned params.
 * @param {string} passphrase
 * @param {KdfParams} [params]
 * @param {{kdf?: string, policy?: (p: string) => void, minLength?: number}} [opts]
 *   policy: throw to reject a passphrase (replaces the default length check).
 *   Policy only applies when creating (no params given) unless enforcePolicy is desired by caller.
 *   Returned params are JSON-safe: salt is a canonical base64url string. Stored params may carry salt as a base64url
 *   string (as returned) or a Uint8Array; both are accepted.
 * @returns {Promise<{kek: Uint8Array, params: {kdf: string, salt: string, [k: string]: unknown}}>}
 */
export async function kekFromPassphrase(passphrase, params, opts = {}) {
  if (typeof passphrase !== 'string') throw new RecoveryError('INVALID_INPUT', 'passphrase must be a string');
  const creating = params === undefined;
  if (creating) {
    if (opts.policy) opts.policy(passphrase);
    else if (graphemeLength(passphrase.normalize('NFKC')) < (opts.minLength ?? DEFAULT_MIN_PASSPHRASE_LENGTH)) {
      throw new RecoveryError('PASSPHRASE_TOO_SHORT', `passphrase must be at least ${opts.minLength ?? DEFAULT_MIN_PASSPHRASE_LENGTH} characters`);
    }
  } else if (passphrase.length === 0) {
    throw new RecoveryError('INVALID_INPUT', 'passphrase required');
  }
  const kdfName = params?.kdf ?? opts.kdf ?? 'pbkdf2-sha256';
  const impl = registry.get(kdfName);
  if (!impl) throw new RecoveryError('UNKNOWN_KDF', 'unknown kdf');
  if (passphrase.length > MAX_PASSPHRASE_CHARS) throw new RecoveryError('INVALID_INPUT', 'passphrase too long');
  const given = params ?? impl.defaultParams();
  if (!given || typeof given !== 'object') throw new RecoveryError('INVALID_INPUT', 'params must be an object');
  // revive salt from its JSON form (base64url string) to bytes
  const salt = typeof given.salt === 'string' ? b64uDecode(given.salt, MAX_SALT_BYTES) : given.salt;
  const p = { ...given, salt };
  impl.validateParams(p);
  const pw = enc.encode(passphrase.normalize('NFKC'));
  let kek;
  try { kek = await impl.derive(pw, p); } finally { pw.fill(0); }
  if (!(kek instanceof Uint8Array) || kek.length !== 32) throw new RecoveryError('KDF_FAILED', 'kdf must return 32 bytes');
  return { kek, params: { ...p, salt: b64uEncode(p.salt) } };
}

/**
 * Plain-text printable recovery sheet. No personal data; caller passes only the key.
 * @param {string} recoveryKeyText encoded key from generateRecoveryKey()
 * @param {{createdAt?: Date}} [opts] date is the only metadata included
 * @returns {string}
 */
export function renderRecoverySheet(recoveryKeyText, opts = {}) {
  if (typeof recoveryKeyText !== 'string' || !recoveryKeyText) throw new RecoveryError('INVALID_INPUT', 'recovery key text required');
  const date = (opts.createdAt ?? new Date()).toISOString().slice(0, 10);
  const groups = recoveryKeyText.split('-');
  const lines = [];
  for (let i = 0; i < groups.length; i += 4) lines.push('    ' + groups.slice(i, i + 4).join('  '));
  return [
    'AEGISTOR RECOVERY KEY',
    '=====================',
    `Created: ${date}`,
    '',
    lines.join('\n'),
    '',
    'WARNINGS',
    '- This key is the ONLY way to recover your data if you lose your passkey and passphrase.',
    '- Aegistor cannot reset it or recover it for you. Nobody else can.',
    '- Anyone who has this key can read ALL of your data. Keep it private.',
    '- Print it or write it down; store it somewhere safe and offline (e.g. a safe).',
    '- Do not photograph it, email it, or store it in cloud notes or a password manager that syncs unencrypted.',
    '- Letters are case-insensitive. O is read as 0; I and L are read as 1. Hyphens and spaces are ignored.',
    '- The last 3 bytes are a checksum, so typos are detected when you enter it.',
    '',
  ].join('\n');
}
