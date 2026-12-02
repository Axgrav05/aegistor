import { test } from 'node:test';
import assert from 'node:assert/strict';
import { STATIC_CSP } from '../src/static.js';
import { buildCsp } from '../../web/src/config.js';

test('worker static CSP matches web buildCsp(null)', () => {
  assert.equal(STATIC_CSP, buildCsp(null));
});
