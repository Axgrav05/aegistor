// SPDX-License-Identifier: Apache-2.0
// SYNTHETIC WebAuthn authenticator for tests: a real P-256 keypair that builds authenticatorData / clientDataJSON itself.
// This is NOT a real authenticator or browser; it only proves the verifier against the spec's byte formats.
import { createHash, generateKeyPairSync, sign, randomBytes } from 'node:crypto';

const b64u = (buf) => Buffer.from(buf).toString('base64url');
export const sha256 = (x) => createHash('sha256').update(x).digest();

/**
 * @param {{origin?: string, rpId?: string, signCount?: number}} [o]
 */
export function createAuthenticator({ origin = 'https://aegistor.test', rpId = 'aegistor.test', signCount = 0 } = {}) {
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const credentialId = b64u(randomBytes(32));
  const publicKeyB64 = b64u(publicKey.export({ type: 'spki', format: 'der' }));
  let counter = signCount;
  return {
    credentialId,
    publicKey: publicKeyB64,
    /** Build an assertion for `challenge`. Overrides let tests break one thing at a time. */
    assert(challenge, o = {}) {
      const {
        type = 'webauthn.get', origin: org = origin, rpId: rp = rpId, flags = 0x05, count, key = privateKey,
        extraClientData = {}, tamper = null, credentialId: cid = credentialId, ieee = false,
      } = o;
      const n = count ?? (counter = counter === 0 && signCount === 0 ? 0 : counter + 1);
      const clientDataJSON = Buffer.from(JSON.stringify({ type, challenge, origin: org, crossOrigin: false, ...extraClientData }));
      const authData = Buffer.alloc(37);
      sha256(rp).copy(authData, 0);
      authData[32] = flags;
      authData.writeUInt32BE(n >>> 0, 33);
      let sig = sign('sha256', Buffer.concat([authData, sha256(clientDataJSON)]), { key, dsaEncoding: ieee ? 'ieee-p1363' : 'der' });
      if (tamper === 'sig') { sig = Buffer.from(sig); sig[sig.length - 1] ^= 1; }
      return { credentialId: cid, clientDataJSON: b64u(clientDataJSON), authenticatorData: b64u(authData), signature: b64u(sig) };
    },
  };
}
