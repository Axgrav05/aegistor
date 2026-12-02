// SPDX-License-Identifier: Apache-2.0
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, writeFileSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import {
  OcrAdapterError,
  createCommandAdapter,
  createTesseractAdapter,
  manualAdapter,
  rowsToText,
  validatePages,
} from '../src/index.js';

const PNG = new Uint8Array([137, 80, 78, 71]);

test('manualAdapter returns an empty result flagged for manual entry', async () => {
  const result = await manualAdapter.recognize(PNG, { mime: 'image/png' });
  assert.deepEqual(result, { pages: [], needsManualEntry: true });
});

test('manualAdapter rejects non-byte input', async () => {
  await assert.rejects(() => manualAdapter.recognize('not bytes'), TypeError);
});

test('rowsToText orders fragments by x, joins rows and pages', () => {
  const text = rowsToText([
    {
      rows: [
        [
          { text: '19.74', x: 200, xEnd: 240 },
          { text: 'TOTAL', x: 10, xEnd: 50 },
        ],
        [],
        [{ text: 'THANK YOU', x: 10, xEnd: 90 }],
      ],
    },
    { rows: [[{ text: 'page two', x: 0, xEnd: 40 }]] },
  ]);
  assert.equal(text, 'TOTAL 19.74\nTHANK YOU\n\npage two');
});

test('rowsToText of no pages is empty string', () => {
  assert.equal(rowsToText([]), '');
  assert.throws(() => rowsToText('x'), TypeError);
});

test('validatePages rejects malformed shapes with BAD_RESULT', () => {
  const cases = [
    null,
    {},
    { pages: [{}] },
    { pages: [{ rows: [{}] }] },
    { pages: [{ rows: [[{ text: 1, x: 0, xEnd: 1 }]] }] },
    { pages: [{ rows: [[{ text: 'a', x: 'left', xEnd: 1 }]] }] },
  ];
  for (const value of cases) {
    assert.throws(
      () => validatePages(value),
      (err) => err instanceof OcrAdapterError && err.code === 'BAD_RESULT',
    );
  }
});

test('tesseractAdapter without a loader throws TESSERACT_NOT_PROVIDED', async () => {
  const adapter = createTesseractAdapter();
  await assert.rejects(
    () => adapter.recognize(PNG, { mime: 'image/png' }),
    (err) => err instanceof OcrAdapterError && err.code === 'TESSERACT_NOT_PROVIDED',
  );
});

test('tesseractAdapter groups word boxes into rows using a fake module', async () => {
  const calls = { created: [], recognized: 0, terminated: 0 };
  const fake = {
    createWorker: async (lang) => {
      calls.created.push(lang);
      return {
        recognize: async (bytes) => {
          calls.recognized += 1;
          assert.equal(bytes.length, PNG.length);
          return {
            data: {
              text: 'ignored when words exist',
              words: [
                { text: 'TOTAL', bbox: { x0: 10, y0: 100, x1: 60, y1: 120 } },
                { text: '$19.74', bbox: { x0: 200, y0: 102, x1: 260, y1: 121 } },
                { text: 'THANK', bbox: { x0: 10, y0: 200, x1: 70, y1: 220 } },
                { text: '   ', bbox: { x0: 0, y0: 0, x1: 1, y1: 1 } },
                { text: 'YOU', bbox: { x0: 80, y0: 201, x1: 120, y1: 219 } },
              ],
            },
          };
        },
        terminate: async () => {
          calls.terminated += 1;
        },
      };
    },
  };
  const adapter = createTesseractAdapter({ loader: async () => fake, lang: 'eng' });
  const result = await adapter.recognize(PNG, { mime: 'image/png' });

  assert.deepEqual(calls.created, ['eng']);
  assert.equal(calls.recognized, 1);
  assert.equal(calls.terminated, 1);
  assert.equal(result.needsManualEntry, false);
  assert.deepEqual(result.pages[0].rows, [
    [
      { text: 'TOTAL', x: 10, xEnd: 60 },
      { text: '$19.74', x: 200, xEnd: 260 },
    ],
    [
      { text: 'THANK', x: 10, xEnd: 70 },
      { text: 'YOU', x: 80, xEnd: 120 },
    ],
  ]);
  assert.equal(rowsToText(result.pages), 'TOTAL $19.74\nTHANK YOU');
});

test('tesseractAdapter falls back to text lines when no word boxes exist', async () => {
  const fake = {
    createWorker: async () => ({
      recognize: async () => ({ data: { text: 'TOTAL 5.00\n\nTHANKS\n' } }),
      terminate: async () => {},
    }),
  };
  const result = await createTesseractAdapter({ loader: async () => fake }).recognize(PNG);
  assert.deepEqual(result.pages[0].rows, [[{ text: 'TOTAL 5.00', x: 0, xEnd: 0 }], [{ text: 'THANKS', x: 0, xEnd: 0 }]]);
});

test('tesseractAdapter reports load failure and bad modules as typed errors', async () => {
  await assert.rejects(
    () => createTesseractAdapter({ loader: async () => { throw new Error('missing'); } }).recognize(PNG),
    (err) => err instanceof OcrAdapterError && err.code === 'TESSERACT_LOAD_FAILED' && err.cause instanceof Error,
  );
  await assert.rejects(
    () => createTesseractAdapter({ loader: async () => ({}) }).recognize(PNG),
    (err) => err instanceof OcrAdapterError && err.code === 'TESSERACT_BAD_MODULE',
  );
  assert.throws(() => createTesseractAdapter({ loader: 'tesseract.js' }), TypeError);
});

/**
 * Writes an executable Node helper. Its argv after the node script is
 * [marker, ...args, inputFile]; it records that argv in the marker file.
 * @param {string} dir
 * @param {string} body
 */
function writeHelper(dir, body) {
  const path = join(dir, 'helper.mjs');
  writeFileSync(path, `#!${process.execPath}\nimport { writeFileSync, statSync } from 'node:fs';\n${body}\n`, { mode: 0o755 });
  return path;
}

const SUCCESS_BODY = `
const argv = process.argv.slice(2);
writeFileSync(argv[0], JSON.stringify(argv));
const input = argv[argv.length - 1];
const size = statSync(input).size;
process.stdout.write(JSON.stringify({ pages: [{ rows: [[
  { text: 'TOTAL', x: 1, xEnd: 5 },
  { text: 'bytes=' + size, x: 6, xEnd: 12 },
]] }] }));
`;

test('commandAdapter runs the helper without a shell and parses its JSON', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'ocr-test-'));
  try {
    const marker = join(dir, 'marker.json');
    const helper = writeHelper(dir, SUCCESS_BODY);
    const adapter = createCommandAdapter({ command: helper, args: [marker, '$(echo injected)'] });
    const result = await adapter.recognize(PNG, { mime: 'image/png' });

    assert.equal(result.needsManualEntry, false);
    assert.equal(rowsToText(result.pages), 'TOTAL bytes=4');

    const argv = JSON.parse(readFileSync(marker, 'utf8'));
    assert.equal(argv[0], marker);
    assert.equal(argv[1], '$(echo injected)', 'shell metacharacters are passed literally');
    assert.match(argv[2], /input\.png$/);
    assert.equal(existsSync(dirname(argv[2])), false, 'temporary input directory is removed');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('commandAdapter enforces timeout, output cap, exit status and JSON validity', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'ocr-test-'));
  try {
    const slow = createCommandAdapter({ command: writeHelper(dir, 'setTimeout(() => {}, 10000);'), timeoutMs: 200 });
    await assert.rejects(() => slow.recognize(PNG, { mime: 'image/png' }), (e) => e.code === 'TIMEOUT');

    const big = createCommandAdapter({
      command: writeHelper(dir, "process.stdout.write('x'.repeat(100000));"),
      maxOutputBytes: 1000,
    });
    await assert.rejects(() => big.recognize(PNG, { mime: 'image/png' }), (e) => e.code === 'OUTPUT_TOO_LARGE');

    const junk = createCommandAdapter({ command: writeHelper(dir, "process.stdout.write('not json');") });
    await assert.rejects(() => junk.recognize(PNG, { mime: 'image/png' }), (e) => e.code === 'BAD_OUTPUT');

    const failing = createCommandAdapter({ command: writeHelper(dir, 'process.exit(3);') });
    await assert.rejects(() => failing.recognize(PNG, { mime: 'image/png' }), (e) => e.code === 'HELPER_FAILED');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// Regression: inherited Object keys must not pass the MIME allowlist.
test('regression: prototype keys are not valid mime types', async () => {
  const adapter = createCommandAdapter({ command: '/bin/true' });
  for (const mime of ['constructor', '__proto__', 'toString', 'hasOwnProperty']) {
    await assert.rejects(
      () => adapter.recognize(PNG, { mime }),
      (e) => e instanceof OcrAdapterError && e.code === 'UNSUPPORTED_MIME',
      mime,
    );
  }
});

// Regression: oversized input is refused before any temporary file is written.
test('regression: commandAdapter refuses input over maxInputBytes before running the helper', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'ocr-test-'));
  try {
    const marker = join(dir, 'marker.json');
    const adapter = createCommandAdapter({ command: writeHelper(dir, SUCCESS_BODY), args: [marker], maxInputBytes: 3 });
    await assert.rejects(
      () => adapter.recognize(PNG, { mime: 'image/png' }),
      (e) => e instanceof OcrAdapterError && e.code === 'INPUT_TOO_LARGE',
    );
    assert.equal(existsSync(marker), false, 'helper must not run for oversized input');
    assert.throws(() => createCommandAdapter({ command: '/bin/true', maxInputBytes: 0 }), RangeError);
    assert.throws(() => createCommandAdapter({ command: '/bin/true', maxInputBytes: 1e12 }), RangeError);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// Regression: on timeout, helper grandchildren are killed with the helper's process group.
test('regression: timeout kills helper grandchildren as well', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'ocr-test-'));
  try {
    const pidFile = join(dir, 'child.pid');
    const body = `
import { spawn } from 'node:child_process';
const child = spawn(process.execPath, ['-e', 'setTimeout(() => {}, 30000)'], { stdio: 'ignore' });
writeFileSync(process.argv[2], String(child.pid));
setTimeout(() => {}, 30000);
`;
    const adapter = createCommandAdapter({ command: writeHelper(dir, body), args: [pidFile], timeoutMs: 1000 });
    await assert.rejects(() => adapter.recognize(PNG, { mime: 'image/png' }), (e) => e.code === 'TIMEOUT');

    const pid = Number(readFileSync(pidFile, 'utf8'));
    assert.ok(Number.isInteger(pid) && pid > 0);
    const deadline = Date.now() + 3000;
    let alive = true;
    while (alive && Date.now() < deadline) {
      try {
        process.kill(pid, 0);
        await new Promise((r) => setTimeout(r, 50));
      } catch {
        alive = false;
      }
    }
    assert.equal(alive, false, 'grandchild must not survive the timeout');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('commandAdapter validates configuration and mime types', async () => {
  assert.throws(() => createCommandAdapter({ command: 'helper' }), TypeError);
  assert.throws(() => createCommandAdapter({ command: '/bin/true', args: ['ok', 1] }), TypeError);
  assert.throws(() => createCommandAdapter({ command: '/bin/true', timeoutMs: 0 }), RangeError);
  assert.throws(() => createCommandAdapter({ command: '/bin/true', maxOutputBytes: 1e12 }), RangeError);
  const adapter = createCommandAdapter({ command: '/bin/true' });
  await assert.rejects(
    () => adapter.recognize(PNG, { mime: 'text/html' }),
    (e) => e.code === 'UNSUPPORTED_MIME',
  );
});
