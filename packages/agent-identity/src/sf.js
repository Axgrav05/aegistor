// SPDX-License-Identifier: Apache-2.0
// Minimal, strict RFC 8941 Structured Fields subset used by RFC 9421.
// Supported: dictionaries whose members are (a) inner lists of sf-strings with
// integer/string parameters, (b) byte sequences, or (c) sf-strings.
// Everything else (tokens, decimals, booleans, bare keys, component parameters,
// duplicate keys, trailing commas) is rejected rather than interpreted.

import { SignatureParseError } from './errors.js';

const MAX_LEN = 8192;
const MAX_ITEMS = 32;
const B64 = /^[A-Za-z0-9+/]*={0,2}$/;

/** @param {string} code @returns {never} */
function fail(code) {
  throw new SignatureParseError(code);
}

/**
 * @typedef {{ components: string[], params: Array<[string, string|number]> }} InnerList
 */

class Parser {
  /** @param {string} s */
  constructor(s) {
    if (typeof s !== 'string' || s.length === 0 || s.length > MAX_LEN) fail('malformed-header');
    // Only printable ASCII; rejects CR/LF/NUL and obs-text.
    for (let k = 0; k < s.length; k++) {
      const c = s.charCodeAt(k);
      if (c < 0x20 || c > 0x7e) fail('malformed-header');
    }
    this.s = s.replace(/^[ \t]+|[ \t]+$/g, '');
    this.i = 0;
    if (this.s.length === 0) fail('malformed-header');
  }
  eof() { return this.i >= this.s.length; }
  peek() { return this.s[this.i]; }
  ows() { while (this.peek() === ' ' || this.peek() === '\t') this.i++; }

  key() {
    const start = this.i;
    const first = this.peek();
    if (!(first && /[a-z*]/.test(first))) fail('malformed-key');
    this.i++;
    while (!this.eof() && /[a-z0-9_.*-]/.test(this.peek())) this.i++;
    return this.s.slice(start, this.i);
  }

  string() {
    if (this.peek() !== '"') fail('malformed-string');
    this.i++;
    let out = '';
    for (;;) {
      if (this.eof()) fail('unterminated-string');
      const c = this.s[this.i++];
      if (c === '\\') {
        const n = this.s[this.i++];
        if (n !== '"' && n !== '\\') fail('bad-escape');
        out += n;
      } else if (c === '"') {
        return out;
      } else {
        out += c;
      }
    }
  }

  integer() {
    const start = this.i;
    if (this.peek() === '-') this.i++;
    const d = this.i;
    while (!this.eof() && /[0-9]/.test(this.peek())) this.i++;
    const len = this.i - d;
    if (len < 1 || len > 15) fail('bad-integer');
    if (this.peek() === '.') fail('decimal-unsupported');
    return Number(this.s.slice(start, this.i));
  }

  bytes() {
    if (this.peek() !== ':') fail('malformed-bytes');
    this.i++;
    const end = this.s.indexOf(':', this.i);
    if (end < 0) fail('malformed-bytes');
    const b64 = this.s.slice(this.i, end);
    this.i = end + 1;
    if (!B64.test(b64) || b64.length % 4 !== 0 || b64.length === 0) fail('bad-base64');
    const buf = Buffer.from(b64, 'base64');
    if (buf.toString('base64') !== b64) fail('bad-base64'); // non-canonical padding bits
    return buf;
  }

  /** @returns {Array<[string, string|number]>} */
  params() {
    /** @type {Array<[string, string|number]>} */
    const out = [];
    const seen = new Set();
    while (this.peek() === ';') {
      this.i++;
      const k = this.key();
      if (this.peek() !== '=') fail('bare-parameter');
      this.i++;
      const c = this.peek();
      let v;
      if (c === '"') v = this.string();
      else if (c === '-' || (c && /[0-9]/.test(c))) v = this.integer();
      else fail('unsupported-parameter-type');
      if (seen.has(k)) fail('duplicate-parameter');
      seen.add(k);
      out.push([k, v]);
    }
    return out;
  }

  /** @returns {InnerList} */
  innerList() {
    if (this.peek() !== '(') fail('expected-inner-list');
    this.i++;
    /** @type {string[]} */
    const components = [];
    for (;;) {
      while (this.peek() === ' ') this.i++;
      if (this.peek() === ')') { this.i++; break; }
      if (this.eof()) fail('unterminated-inner-list');
      const name = this.string();
      if (this.peek() === ';') fail('component-parameters-unsupported');
      if (this.peek() !== ' ' && this.peek() !== ')') fail('malformed-inner-list');
      if (components.includes(name)) fail('duplicate-component');
      components.push(name);
      if (components.length > MAX_ITEMS) fail('too-many-components');
    }
    return { components, params: this.params() };
  }

  /**
   * @template T
   * @param {() => T} valueFn
   * @returns {Map<string, T>}
   */
  dictionary(valueFn) {
    /** @type {Map<string, T>} */
    const out = new Map();
    for (;;) {
      const k = this.key();
      if (this.peek() !== '=') fail('bare-key');
      this.i++;
      const v = valueFn();
      if (out.has(k)) fail('duplicate-label');
      out.set(k, v);
      this.ows();
      if (this.eof()) break;
      if (this.peek() !== ',') fail('malformed-dictionary');
      this.i++;
      this.ows();
      if (this.eof()) fail('trailing-comma');
    }
    return out;
  }
}

/** @param {string} v @returns {Map<string, InnerList>} */
export function parseInnerListDictionary(v) {
  const p = new Parser(v);
  return p.dictionary(() => p.innerList());
}

/** @param {string} v @returns {Map<string, Buffer>} */
export function parseByteSequenceDictionary(v) {
  const p = new Parser(v);
  return p.dictionary(() => p.bytes());
}

/** @param {string} v @returns {Map<string, string>} */
export function parseStringDictionary(v) {
  const p = new Parser(v);
  return p.dictionary(() => p.string());
}

/** Parse a field value that is exactly one sf-string. @param {string} v */
export function parseSingleString(v) {
  const p = new Parser(v);
  const s = p.string();
  if (!p.eof()) fail('trailing-data');
  return s;
}

/** @param {string} s */
export function serializeString(s) {
  return '"' + s.replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"';
}

/**
 * Canonical serialization of an inner list + parameters (the value of
 * "@signature-params" in the signature base).
 * @param {InnerList} il
 */
export function serializeInnerList(il) {
  let out = '(' + il.components.map(serializeString).join(' ') + ')';
  for (const [k, v] of il.params) {
    out += ';' + k + '=' + (typeof v === 'number' ? String(v) : serializeString(v));
  }
  return out;
}
