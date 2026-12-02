// SPDX-License-Identifier: Apache-2.0
// RFC 9421 section 2.5 signature base construction.

import { SignatureParseError } from './errors.js';
import { serializeString, serializeInnerList } from './sf.js';

/** Derived components this module supports. Everything else starting with "@" is rejected. */
export const SUPPORTED_DERIVED = Object.freeze([
  '@method', '@authority', '@target-uri', '@path', '@query',
]);

const TOKEN = /^[a-z0-9!#$%&'*+.^_`|~-]+$/;
// Never allowed as covered fields: they are the signature itself / its metadata.
const FORBIDDEN_FIELDS = new Set(['signature', 'signature-input']);

/**
 * Throws SignatureParseError('unsupported-component') unless supported.
 * Supported: the derived list above, and any lowercase HTTP field name
 * (no parameters such as ;sf ;bs ;key ;req ;tr).
 * @param {string} name
 */
export function assertSupportedComponent(name) {
  if (name.startsWith('@')) {
    if (!SUPPORTED_DERIVED.includes(name)) throw new SignatureParseError('unsupported-component');
    return;
  }
  if (!TOKEN.test(name) || FORBIDDEN_FIELDS.has(name)) {
    throw new SignatureParseError('unsupported-component');
  }
}

/**
 * Normalize headers (plain object, Headers, Map, or an array of [name, value] pairs) to Map<lowercase name, string[]>.
 * @param {any} h
 * @returns {Map<string, string[]>}
 */
export function normalizeHeaders(h) {
  /** @type {Map<string, string[]>} */
  const m = new Map();
  /** @param {any} k @param {any} v */
  const add = (k, v) => {
    const key = String(k).toLowerCase();
    const arr = m.get(key) ?? [];
    if (Array.isArray(v)) for (const x of v) arr.push(String(x));
    else if (v !== undefined && v !== null) arr.push(String(v));
    m.set(key, arr);
  };
  if (Array.isArray(h)) {
    for (const pair of h) {
      if (!Array.isArray(pair) || pair.length !== 2) throw new TypeError('header arrays must contain [name, value] pairs');
      add(pair[0], pair[1]);
    }
  } else if (h && typeof h.forEach === 'function' && typeof h.get === 'function') {
    h.forEach((/** @type {any} */ v, /** @type {any} */ k) => add(k, v));
  } else if (h && typeof h === 'object') {
    for (const k of Object.keys(h)) add(k, h[k]);
  } else {
    throw new TypeError('headers must be an object, Headers or Map');
  }
  return m;
}

/**
 * Value of a covered header field per RFC 9421 2.1: values trimmed, multiple
 * values combined with ", ". CR/LF/NUL are rejected (no obs-fold, no injection).
 * @param {Map<string, string[]>} headers @param {string} name
 */
function fieldValue(headers, name) {
  const vals = headers.get(name);
  if (!vals || vals.length === 0) throw new SignatureParseError('missing-component');
  return vals.map((v) => {
    if (/[\r\n\0]/.test(v)) throw new SignatureParseError('bad-header-value');
    return v.trim();
  }).join(', ');
}

/**
 * @param {{method:string,url:string,headers:any}} request
 * @param {Map<string,string[]>} headers
 * @param {string} name
 */
function componentValue(request, headers, name) {
  if (!name.startsWith('@')) return fieldValue(headers, name);
  const u = new URL(request.url);
  switch (name) {
    case '@method':
      if (!/^[A-Za-z]+$/.test(request.method)) throw new SignatureParseError('bad-method');
      return request.method; // case-sensitive per HTTP; callers must pass e.g. "GET"
    case '@authority':
      return u.host; // lowercased, default port dropped by WHATWG URL
    case '@target-uri':
      return u.href.split('#')[0];
    case '@path':
      return u.pathname === '' ? '/' : u.pathname;
    case '@query':
      return u.search === '' ? '?' : u.search;
    default:
      throw new SignatureParseError('unsupported-component');
  }
}

/**
 * Build the RFC 9421 signature base, including the "@signature-params" line.
 * @param {{method:string,url:string,headers:any}} request
 * @param {import('./sf.js').InnerList} sigParams
 * @param {Map<string,string[]>} [normalized] pre-normalized headers
 * @returns {string}
 */
export function buildSignatureBase(request, sigParams, normalized) {
  const headers = normalized ?? normalizeHeaders(request.headers);
  const lines = [];
  for (const name of sigParams.components) {
    assertSupportedComponent(name);
    const v = componentValue(request, headers, name);
    lines.push(`${serializeString(name)}: ${v}`);
  }
  lines.push(`"@signature-params": ${serializeInnerList(sigParams)}`);
  return lines.join('\n');
}
