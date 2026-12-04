// SPDX-License-Identifier: UNLICENSED
// Onboarding + unlock. Pure logic; WebAuthn (`credentials`) and randomness are injected.
import { generateDek, importKek, wrapDek, openSession, b64uEncode, b64uDecode } from '../../../packages/crypto-core/src/index.js';
import { generateRecoveryKey, kekFromRecoveryKey, parseRecoveryKey, encodeRecoveryKey, kekFromPassphrase } from '../../../packages/recovery/src/index.js';
import {
  enrollPasskey, deriveKekFromPrf, makeEnrollment, addEnrollment, createEnrollmentState,
  passkeyMethod, unlock, toB64u,
} from '../../../packages/passkey-unlock/src/index.js';

export const VAULT_VERSION = 1;
export const PASSKEY_PURPOSE = 'aegistor/web/vault-dek';
const enc = new TextEncoder();

export class VaultError extends Error {
  /** @param {'INVALID_INPUT'|'CONFIRM_MISMATCH'|'NOT_CONFIRMED'|'NO_METHODS'} code */
  constructor(code, message) { super(message); this.name = 'VaultError'; this.code = code; }
}

const defaultRandom = (n) => crypto.getRandomValues(new Uint8Array(n));

/** Holds a secret string and hands it out exactly once. */
export function onceBox(value) {
  let v = value;
  return {
    get taken() { return v === null; },
    /** @returns {string} @throws if already taken */
    take() {
      if (v === null) throw new VaultError('NOT_CONFIRMED', 'value was already shown');
      const out = v; v = null; return out;
    },
  };
}

const ctxOf = (r) => ({ userId: r.userId, deviceId: r.deviceId, epoch: r.epoch });

/**
 * Step 1 of onboarding. Creates the DEK, the recovery key, an optional passphrase wrapping and an optional passkey.
 * NOTHING is persisted here. The caller shows `recoveryKey.take()` once, then calls `confirm(typedKey)`, which
 * (only on a correct re-entry) persists the vault record through `save` and returns the open session.
 * A failed optional passkey does not fail onboarding; see `passkey` in the result.
 * @param {{userId: string, deviceId: string, save: (record: object) => Promise<void>,
 *   passphrase?: string, passkey?: {credentials: object, rpId: string, rpName: string, userName: string, label: string},
 *   random?: (n: number) => Uint8Array, now?: () => Date}} o
 */
export async function startOnboarding({ userId, deviceId, save, passphrase, passkey, random = defaultRandom, now = () => new Date() }) {
  if (typeof save !== 'function') throw new VaultError('INVALID_INPUT', 'save required');
  const record = { v: VAULT_VERSION, userId, deviceId, epoch: 0, createdAt: now().toISOString() };
  const ctx = ctxOf(record);
  const dek = await generateDek();

  const rk = await generateRecoveryKey();
  const rkText = rk.text;
  const salt = random(16);
  let rkKek;
  try { rkKek = await importKek(await kekFromRecoveryKey(rk.bytes, { salt }), { zero: true }); } finally { rk.bytes.fill(0); }
  const recoveryWrapped = await wrapDek(rkKek, dek, ctx);
  record.recovery = { salt: b64uEncode(salt), wrapped: recoveryWrapped };

  if (passphrase !== undefined) {
    const { kek, params } = await kekFromPassphrase(passphrase); // enforces min length; throws RecoveryError
    record.passphrase = { params, wrapped: await wrapDek(await importKek(kek, { zero: true }), dek, ctx) };
  }

  let passkeyResult = { enrolled: false, reason: 'not_requested' };
  record.passkeys = { prfSalt: null, state: createEnrollmentState({ hasRecoveryWrapping: true }), wraps: {} };
  if (passkey) {
    const prfSalt = random(32);
    try {
      const r = await enrollPasskey({
        credentials: passkey.credentials, rpId: passkey.rpId, rpName: passkey.rpName,
        userId: enc.encode(userId).slice(0, 64), userName: passkey.userName,
        challenge: random(32), getChallenge: random(32), prfSalt,
      });
      if (!r.supported) {
        passkeyResult = { enrolled: false, reason: 'prf_unsupported' };
      } else {
        const kek = await importKek(await deriveKekFromPrf(r.prfFirst, { credentialId: r.credentialId, purpose: PASSKEY_PURPOSE }), { zero: true });
        r.prfFirst.fill(0);
        const ref = `pk-${toB64u(r.credentialId).slice(0, 16)}`;
        record.passkeys.prfSalt = toB64u(prfSalt);
        record.passkeys.wraps[ref] = await wrapDek(kek, dek, ctx);
        record.passkeys.state = addEnrollment(record.passkeys.state, makeEnrollment({
          credentialId: r.credentialId, label: passkey.label, prfSalt, transports: r.transports, wrappedDekRef: ref, createdAt: now(),
        }));
        passkeyResult = { enrolled: true, credentialId: toB64u(r.credentialId), ...(r.publicKey ? { stepupPublicKey: toB64u(r.publicKey) } : {}) };
      }
    } catch (e) {
      passkeyResult = { enrolled: false, reason: 'enroll_failed', code: e?.code ?? e?.name ?? 'ERROR' };
    }
  }

  const session = await openSession(recoveryWrapped, rkKek, ctx);
  let pendingText = rkText;
  let done = false;
  return {
    record: structuredClone(record), // inspection only; not persisted yet
    passkey: passkeyResult,
    recoveryKey: onceBox(rkText),
    /** Persist only after the user proves they can re-enter the recovery key. */
    async confirm(typedKey) {
      if (done) throw new VaultError('NOT_CONFIRMED', 'already confirmed');
      let typed;
      try { typed = await encodeRecoveryKey(await parseRecoveryKey(typedKey)); } catch { throw new VaultError('CONFIRM_MISMATCH', 'recovery key does not match'); }
      if (typed !== pendingText) throw new VaultError('CONFIRM_MISMATCH', 'recovery key does not match');
      await save(record);
      done = true; pendingText = null;
      return { session, record };
    },
    /** Abandon onboarding: close the session, persist nothing. */
    abort() { session.close(); pendingText = null; done = true; },
  };
}

/** Methods offered for a record (which unlock inputs are even meaningful). */
export function availableMethods(record) {
  return {
    passkey: (record?.passkeys?.state?.enrollments ?? []).some((e) => !e.revoked && !e.revokedAt && e.wrappedDekRef),
    recoveryKey: !!record?.recovery,
    passphrase: !!record?.passphrase,
  };
}

/**
 * Unlock with whichever inputs are supplied, in the order passkey, recovery key, passphrase.
 * Failures are deliberately uniform (passkey-unlock UnlockError lists only method types attempted).
 * @param {{record: object, passkey?: {credentials: object, rpId: string}, recoveryKey?: string, passphrase?: string,
 *   random?: (n: number) => Uint8Array}} o
 * @returns {Promise<{session: import('../../../packages/crypto-core/src/index.js').Session, type: string}>}
 */
export async function unlockVault({ record, passkey, recoveryKey, passphrase, random = defaultRandom }) {
  const ctx = ctxOf(record);
  const methods = [];
  if (passkey) {
    methods.push(passkeyMethod({
      credentials: passkey.credentials, rpId: passkey.rpId, enrollments: record.passkeys.state.enrollments,
      challenge: random(32), purpose: PASSKEY_PURPOSE,
    }));
  }
  if (recoveryKey !== undefined) {
    methods.push({
      type: 'recovery',
      async run() {
        const bytes = await parseRecoveryKey(recoveryKey);
        try { return await kekFromRecoveryKey(bytes, { salt: b64uDecode(record.recovery.salt, 64) }); } finally { bytes.fill(0); }
      },
    });
  }
  if (passphrase !== undefined) {
    methods.push({
      type: 'passphrase',
      async run() {
        if (!record.passphrase) throw new Error('no passphrase wrapping');
        return (await kekFromPassphrase(passphrase, record.passphrase.params)).kek;
      },
    });
  }
  if (methods.length === 0) throw new VaultError('NO_METHODS', 'no unlock input supplied');

  let session = null;
  const wrapsFor = (type) => {
    if (type === 'recovery') return [record.recovery.wrapped];
    if (type === 'passphrase') return [record.passphrase.wrapped];
    return Object.values(record.passkeys.wraps);
  };
  const verify = async (kek, method) => {
    for (const wrapped of wrapsFor(method.type)) {
      try {
        const key = await importKek(new Uint8Array(kek), { zero: true });
        session = await openSession(wrapped, key, ctx);
        return true;
      } catch { /* try next wrapping */ }
    }
    return false;
  };
  const { type, kek } = await unlock({ methods, verify });
  kek.fill(0);
  return { session, type };
}
