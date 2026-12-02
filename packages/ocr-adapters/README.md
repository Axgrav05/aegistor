# @aegistor/ocr-adapters

Pluggable OCR adapters with one result shape. Zero dependencies. Apache-2.0.

## Contract

```js
const result = await adapter.recognize(bytes, { mime: 'image/png' });
// {
//   pages: [{ rows: [[{ text, x, xEnd }, ...], ...] }],
//   needsManualEntry: boolean,
// }
```

Each row is a line of text fragments with left (`x`) and right (`xEnd`) positions.

## Adapters

- `manualAdapter`: reads nothing and returns `{pages: [], needsManualEntry: true}`.
- `createTesseractAdapter({loader, lang?})`: the caller supplies the module, for example
  `createTesseractAdapter({ loader: () => import('tesseract.js') })`. The package
  never imports tesseract.js itself. Without a loader it throws
  `OcrAdapterError` with code `TESSERACT_NOT_PROVIDED`.
- `createCommandAdapter({command, args?, timeoutMs?, maxOutputBytes?, maxInputBytes?})`: runs a
  local helper with `spawn` (no shell). `command` must be an absolute path set
  by the caller. The helper gets `...args` and then a temporary copy of the input file,
  and must print the same JSON shape on stdout. Defaults: 10 s timeout, 1 MB output cap,
  20 MB input cap (`INPUT_TOO_LARGE` is raised before any temp file is written).
  On POSIX the helper runs in its own process group, and on timeout, output overflow or
  exit, the whole group is killed, so helper grandchildren do not survive.

## Helpers

- `rowsToText(pages)`: plain text, fragments left to right, rows on newlines, pages separated by a blank line.
- `validatePages(value)`: validates the JSON shape.

## Errors

All failures throw `OcrAdapterError` with a stable `code`:
`UNSUPPORTED_MIME`, `TESSERACT_NOT_PROVIDED`, `TESSERACT_LOAD_FAILED`,
`TESSERACT_BAD_MODULE`, `TIMEOUT`, `OUTPUT_TOO_LARGE`, `HELPER_FAILED`,
`BAD_OUTPUT`, `BAD_RESULT`.

## Test

```sh
npm test
```

## Gaps

- Apple Vision helper and native wrappers are not included. Only the generic command adapter exists.
- Text-only fallback from Tesseract has no positions (x = 0).
