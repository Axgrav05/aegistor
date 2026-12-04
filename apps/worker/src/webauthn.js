// SPDX-License-Identifier: Apache-2.0

/**
 * SUPERSEDED: the real server-side WebAuthn assertion verification lives in stepup.js (POST /v1/stepup/verify)
 * and only mints short-lived step-up tokens. This stub is unused and always fails closed.
 *
 * @param {{credentialId: string, clientDataJSON: string, authenticatorData: string, signature: string}} _assertion
 * @param {Record<string,any>} _env
 * @returns {Promise<{ok: false, reason: 'not_implemented'}>}
 */
export async function verifyWebAuthnAssertion(_assertion, _env) {
  return { ok: false, reason: 'not_implemented' };
}
