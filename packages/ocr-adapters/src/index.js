// SPDX-License-Identifier: Apache-2.0
/**
 * OCR adapters with one shared contract:
 *
 *   recognize(bytes: Uint8Array, options?: {mime?: string})
 *     -> Promise<{pages: Page[], needsManualEntry: boolean}>
 *
 * where Page = {rows: Fragment[][]} and Fragment = {text, x, xEnd}.
 * Rows are lines of text fragments; x/xEnd are horizontal positions in the
 * source image units (left and right edge of the fragment).
 *
 * The package has no runtime dependencies. Tesseract is supplied by the caller
 * through a loader function, and the command helper path is supplied by the caller.
 *
 * @typedef {{text: string, x: number, xEnd: number}} Fragment
 * @typedef {{rows: Fragment[][]}} Page
 * @typedef {{pages: Page[], needsManualEntry: boolean}} RecognitionResult
 * @typedef {{mime?: string}} RecognizeOptions
 * @typedef {{recognize: (bytes: Uint8Array, options?: RecognizeOptions) => Promise<RecognitionResult>}} OcrAdapter
 */
import { spawn } from 'node:child_process';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { isAbsolute, join } from 'node:path';

/** Typed error for every failure this package raises. */
export class OcrAdapterError extends Error {
  /**
   * @param {string} code stable machine-readable code
   * @param {string} message human-readable description
   * @param {{cause?: unknown}} [options]
   */
  constructor(code, message, options) {
    super(message, options);
    this.name = 'OcrAdapterError';
    /** @type {string} */
    this.code = code;
  }
}

/** A Map, so inherited keys such as "constructor" or "__proto__" never match. */
const MIME_EXTENSIONS = new Map([
  ['image/png', 'png'],
  ['image/jpeg', 'jpg'],
  ['image/webp', 'webp'],
  ['image/tiff', 'tiff'],
  ['application/pdf', 'pdf'],
]);

const MAX_OUTPUT_CAP = 64 * 1024 * 1024;
const MAX_INPUT_CAP = 64 * 1024 * 1024;
const DEFAULT_MAX_INPUT_BYTES = 20 * 1024 * 1024;
const MAX_TIMEOUT_MS = 600_000;

/** @param {unknown} bytes */
function assertBytes(bytes) {
  if (!(bytes instanceof Uint8Array)) {
    throw new TypeError('bytes must be a Uint8Array or Buffer');
  }
}

/** @param {unknown} mime */
function extensionFor(mime) {
  const ext = typeof mime === 'string' ? MIME_EXTENSIONS.get(mime) : undefined;
  if (ext === undefined) {
    throw new OcrAdapterError('UNSUPPORTED_MIME', `unsupported mime type: ${String(mime)}`);
  }
  return ext;
}

/**
 * Validates the rows-of-fragments JSON shape and returns a normalized copy.
 * @param {unknown} value
 * @returns {Page[]}
 */
export function validatePages(value) {
  const bad = (why) => new OcrAdapterError('BAD_RESULT', `invalid OCR result: ${why}`);
  if (!value || typeof value !== 'object' || !Array.isArray(/** @type {any} */ (value).pages)) {
    throw bad('pages must be an array');
  }
  return /** @type {any} */ (value).pages.map((/** @type {any} */ page) => {
    if (!page || !Array.isArray(page.rows)) throw bad('page.rows must be an array');
    return {
      rows: page.rows.map((/** @type {any} */ row) => {
        if (!Array.isArray(row)) throw bad('row must be an array');
        return row.map((/** @type {any} */ f) => {
          if (!f || typeof f.text !== 'string' || !Number.isFinite(f.x) || !Number.isFinite(f.xEnd)) {
            throw bad('fragment needs text (string), x and xEnd (finite numbers)');
          }
          return { text: f.text, x: f.x, xEnd: f.xEnd };
        });
      }),
    };
  });
}

/**
 * Adapter for captured images that the user will type in by hand.
 * It never reads the bytes and always reports needsManualEntry.
 * @type {OcrAdapter}
 */
export const manualAdapter = Object.freeze({
  async recognize(bytes) {
    assertBytes(bytes);
    return { pages: [], needsManualEntry: true };
  },
});

/**
 * Converts Tesseract word boxes into rows, grouping words whose vertical centers
 * are within half a word height of the row's first word.
 * @param {any} data tesseract.js `data` object
 * @returns {Page['rows']}
 */
function tesseractRows(data) {
  const words = (Array.isArray(data?.words) ? data.words : [])
    .filter((/** @type {any} */ w) => w && w.bbox && typeof w.text === 'string' && w.text.trim() !== '')
    .map((/** @type {any} */ w) => {
      const x = Number(w.bbox.x0);
      const xEnd = Number(w.bbox.x1);
      const y0 = Number(w.bbox.y0);
      const y1 = Number(w.bbox.y1);
      return { text: w.text.trim(), x, xEnd, y: (y0 + y1) / 2, h: Math.max(1, y1 - y0) };
    })
    .filter((w) => [w.x, w.xEnd, w.y].every(Number.isFinite));

  if (words.length === 0) {
    const text = typeof data?.text === 'string' ? data.text : '';
    // Without word boxes there are no positions; each line gets x = 0.
    return text
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line !== '')
      .map((line) => [{ text: line, x: 0, xEnd: 0 }]);
  }

  words.sort((a, b) => a.y - b.y || a.x - b.x);
  /** @type {{y: number, h: number, frags: Fragment[]}[]} */
  const groups = [];
  for (const w of words) {
    const current = groups[groups.length - 1];
    if (current && Math.abs(w.y - current.y) <= current.h / 2) {
      current.frags.push({ text: w.text, x: w.x, xEnd: w.xEnd });
    } else {
      groups.push({ y: w.y, h: w.h, frags: [{ text: w.text, x: w.x, xEnd: w.xEnd }] });
    }
  }
  return groups.map((g) => g.frags.sort((a, b) => a.x - b.x));
}

/**
 * Creates a Tesseract adapter. The caller supplies the module loader, so this
 * package never depends on tesseract.js. Example: `() => import('tesseract.js')`.
 * The loaded module must expose `createWorker(lang)` returning a worker with
 * `recognize(bytes)` and `terminate()`.
 * @param {{loader?: () => Promise<any>, lang?: string}} [options]
 * @returns {OcrAdapter}
 */
export function createTesseractAdapter({ loader, lang = 'eng' } = {}) {
  if (loader !== undefined && typeof loader !== 'function') {
    throw new TypeError('tesseract loader must be a function returning the module');
  }
  return Object.freeze({
    async recognize(bytes) {
      assertBytes(bytes);
      if (typeof loader !== 'function') {
        throw new OcrAdapterError(
          'TESSERACT_NOT_PROVIDED',
          'tesseractAdapter needs a loader, for example () => import("tesseract.js"); none was supplied',
        );
      }
      let mod;
      try {
        mod = await loader();
      } catch (cause) {
        throw new OcrAdapterError('TESSERACT_LOAD_FAILED', 'could not load the caller-provided tesseract module', { cause });
      }
      if (!mod || typeof mod.createWorker !== 'function') {
        throw new OcrAdapterError('TESSERACT_BAD_MODULE', 'tesseract module must export createWorker(lang)');
      }
      const worker = await mod.createWorker(lang);
      try {
        const result = await worker.recognize(bytes);
        const rows = tesseractRows(result?.data);
        return { pages: [{ rows }], needsManualEntry: false };
      } finally {
        if (typeof worker.terminate === 'function') await worker.terminate();
      }
    },
  });
}

/**
 * Runs an executable with spawn (no shell), with a strict timeout and output cap.
 * On POSIX the helper leads its own process group, and every exit path kills
 * the whole group, so helper grandchildren cannot outlive the call.
 * @param {string} file
 * @param {string[]} argv
 * @param {{timeoutMs: number, maxOutputBytes: number}} limits
 * @returns {Promise<string>}
 */
function runHelper(file, argv, { timeoutMs, maxOutputBytes }) {
  return new Promise((resolve, reject) => {
    const posix = process.platform !== 'win32';
    const child = spawn(file, argv, {
      shell: false,
      detached: posix,
      stdio: ['ignore', 'pipe', 'ignore'],
      windowsHide: true,
    });
    /** @type {Buffer[]} */
    const chunks = [];
    let total = 0;
    let settled = false;

    const killTree = () => {
      if (posix && child.pid !== undefined) {
        try {
          process.kill(-child.pid, 'SIGKILL');
        } catch {
          // The group is already gone.
        }
      } else {
        child.kill('SIGKILL');
      }
    };
    /** @param {unknown} error @param {string} [value] */
    const finish = (error, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      killTree();
      if (error) reject(error);
      else resolve(/** @type {string} */ (value));
    };

    const timer = setTimeout(
      () => finish(new OcrAdapterError('TIMEOUT', `helper exceeded ${timeoutMs} ms`)),
      timeoutMs,
    );

    child.stdout?.on('data', (/** @type {Buffer} */ chunk) => {
      total += chunk.length;
      if (total > maxOutputBytes) {
        finish(new OcrAdapterError('OUTPUT_TOO_LARGE', `helper output exceeded ${maxOutputBytes} bytes`));
        return;
      }
      chunks.push(chunk);
    });
    child.on('error', (cause) => {
      finish(new OcrAdapterError('HELPER_FAILED', 'helper could not be started', { cause }));
    });
    child.on('close', (code, signal) => {
      if (code !== 0) {
        finish(new OcrAdapterError('HELPER_FAILED', `helper failed: ${String(code ?? signal)}`));
        return;
      }
      finish(null, Buffer.concat(chunks).toString('utf8'));
    });
  });
}

/**
 * Creates an adapter that runs a local helper executable on a temporary copy of the input.
 * The helper receives `...args` followed by the file path and must print the
 * rows-of-fragments JSON on stdout. The executable path comes from the caller
 * and is never read from data.
 * @param {{command: string, args?: string[], timeoutMs?: number, maxOutputBytes?: number, maxInputBytes?: number}} config
 * @returns {OcrAdapter}
 */
export function createCommandAdapter({
  command,
  args = [],
  timeoutMs = 10_000,
  maxOutputBytes = 1_000_000,
  maxInputBytes = DEFAULT_MAX_INPUT_BYTES,
}) {
  if (typeof command !== 'string' || !isAbsolute(command)) {
    throw new TypeError('commandAdapter: command must be an absolute path set by the caller');
  }
  if (!Array.isArray(args) || args.some((a) => typeof a !== 'string')) {
    throw new TypeError('commandAdapter: args must be an array of strings');
  }
  if (!Number.isInteger(timeoutMs) || timeoutMs <= 0 || timeoutMs > MAX_TIMEOUT_MS) {
    throw new RangeError(`commandAdapter: timeoutMs must be an integer in 1..${MAX_TIMEOUT_MS}`);
  }
  if (!Number.isInteger(maxOutputBytes) || maxOutputBytes <= 0 || maxOutputBytes > MAX_OUTPUT_CAP) {
    throw new RangeError(`commandAdapter: maxOutputBytes must be an integer in 1..${MAX_OUTPUT_CAP}`);
  }
  if (!Number.isInteger(maxInputBytes) || maxInputBytes <= 0 || maxInputBytes > MAX_INPUT_CAP) {
    throw new RangeError(`commandAdapter: maxInputBytes must be an integer in 1..${MAX_INPUT_CAP}`);
  }
  const fixedArgs = [...args];
  return Object.freeze({
    async recognize(bytes, options = {}) {
      assertBytes(bytes);
      const ext = extensionFor(options.mime);
      if (bytes.byteLength > maxInputBytes) {
        throw new OcrAdapterError('INPUT_TOO_LARGE', `input exceeds ${maxInputBytes} bytes`);
      }
      const dir = await mkdtemp(join(tmpdir(), 'aegistor-ocr-'));
      try {
        const file = join(dir, `input.${ext}`);
        await writeFile(file, bytes, { mode: 0o600 });
        const stdout = await runHelper(command, [...fixedArgs, file], { timeoutMs, maxOutputBytes });
        let json;
        try {
          json = JSON.parse(stdout);
        } catch (cause) {
          throw new OcrAdapterError('BAD_OUTPUT', 'helper did not print valid JSON', { cause });
        }
        return { pages: validatePages(json), needsManualEntry: false };
      } finally {
        await rm(dir, { recursive: true, force: true });
      }
    },
  });
}

/**
 * Flattens pages to plain text. Fragments are ordered left to right within a row,
 * rows are separated by newlines, and pages by a blank line.
 * @param {Page[]} pages
 * @returns {string}
 */
export function rowsToText(pages) {
  if (!Array.isArray(pages)) throw new TypeError('pages must be an array');
  return pages
    .map((page) =>
      page.rows
        .map((row) =>
          [...row]
            .sort((a, b) => a.x - b.x)
            .map((f) => f.text)
            .join(' '),
        )
        .filter((line) => line.length > 0)
        .join('\n'),
    )
    .filter((pageText) => pageText.length > 0)
    .join('\n\n');
}
