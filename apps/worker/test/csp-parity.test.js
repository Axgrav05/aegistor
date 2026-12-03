import { test } from 'node:test';
import assert from 'node:assert/strict';
import { STATIC_CSP } from '../src/static.js';
import { buildCsp } from '../../web/src/config.js';

test('worker static CSP matches web buildCsp(null)', () => {
  assert.equal(STATIC_CSP, buildCsp(null));
});

import { checkOrigin } from '../src/http.js';
test('same-origin Origin header is allowed without CORS headers; others stay denied', () => {
  const env = { ALLOWED_ORIGINS: '' };
  assert.deepEqual(checkOrigin('https://a.example', env, 'https://a.example'), { present: false, allowed: true });
  assert.deepEqual(checkOrigin('https://evil.example', env, 'https://a.example'), { present: true, allowed: false });
  assert.deepEqual(checkOrigin('https://a.example', env), { present: true, allowed: false });
});
