// License: TBD (see LICENSING.md)

/**
 * FUTURE WORK, NOT IMPLEMENTED: server-side WebAuthn (passkey) verification.
 * Intended flow: a verified assertion would authorize minting a short-lived token
 * (see auth.js) instead of out-of-band minting. Until implemented this always
 * fails closed so nothing can accidentally depend on it.
 *
 * @param {{credentialId: string, clientDataJSON: string, authenticatorData: string, signature: string}} _assertion
 * @param {Record<string,any>} _env
 * @returns {Promise<{ok: false, reason: 'not_implemented'}>}
 */
export async function verifyWebAuthnAssertion(_assertion, _env) {
  return { ok: false, reason: 'not_implemented' };
}
