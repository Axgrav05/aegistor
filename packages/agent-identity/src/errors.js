// SPDX-License-Identifier: Apache-2.0

/** Base class. `code` is a stable machine-readable reason, never contains secrets. */
export class AgentIdentityError extends Error {
  /** @param {string} code @param {string} [message] */
  constructor(code, message) {
    super(message ?? code);
    this.name = new.target.name;
    this.code = code;
  }
}

/** Malformed or ambiguous Signature / Signature-Input / Signature-Agent headers. */
export class SignatureParseError extends AgentIdentityError {}

/** Signature is well formed but fails a policy or cryptographic check. */
export class SignatureVerifyError extends AgentIdentityError {}

/** Programmer/configuration error (bad options). Thrown, never converted to a result. */
export class AgentIdentityConfigError extends AgentIdentityError {}
