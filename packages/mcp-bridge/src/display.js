// SPDX-License-Identifier: Apache-2.0
// Safe text for human approval and step-up prompts. Everything an agent controls (merchant, notes, ids, ...) reaches
// the prompt BEFORE any validation, so it is rendered here with control, invisible and direction-changing characters
// made visible (<U+202E>) and with hard length limits. The output is plain text: a host should still show it as text
// (textContent, never HTML).

// Control, bidi, zero-width, separators and invisible Unicode "tag" characters.
// eslint-disable-next-line no-control-regex
const HIDDEN = /[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]|[\u{E0000}-\u{E007F}]/gu;
const MAX_VALUE = 200;
const MAX_LINES = 24;
const MAX_DEPTH = 4;

/** Makes hidden characters visible and caps the length. */
export function visible(value, max = MAX_VALUE) {
  const s = String(value).replace(HIDDEN, (c) => `<U+${c.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}>`);
  const chars = [...s];
  return chars.length > max ? `${chars.slice(0, max).join('')}...(+${chars.length - max} more)` : s;
}

function flatten(v, path, out, depth) {
  if (out.length >= MAX_LINES) return;
  if (v !== null && typeof v === 'object') {
    if (depth >= MAX_DEPTH) { out.push(`${path} = (nested data omitted)`); return; }
    const entries = Array.isArray(v) ? v.map((x, i) => [String(i), x]) : Object.entries(v);
    for (const [k, x] of entries) { if (out.length >= MAX_LINES) break; flatten(x, `${path}.${visible(k, 40)}`, out, depth + 1); }
    return;
  }
  out.push(`${path} = ${typeof v === 'string' ? JSON.stringify(visible(v)) : visible(v)}`);
}

/**
 * @param {{agentId: string, tool: string, scope?: string, action?: string, args: any, requestDigest: string}} r
 * @returns {{title: string, lines: string[], requestId: string}}
 */
export function renderRequest({ agentId, tool, scope, action, args, requestDigest }) {
  const lines = [`Agent: ${visible(agentId, 80)}`, `Tool: ${visible(tool, 80)}`];
  if (scope) lines.push(`Permission: ${visible(scope, 40)}`);
  if (action) lines.push(`Sensitive action: ${visible(action, 40)}`);
  const rows = [];
  const entries = args !== null && typeof args === 'object' ? Object.entries(args) : [];
  for (const [k, v] of entries) { if (rows.length >= MAX_LINES) break; flatten(v, visible(k, 40), rows, 1); }
  if (entries.length > 0) lines.push('Arguments:', ...rows.slice(0, MAX_LINES).map((r) => `  ${r}`));
  if (rows.length >= MAX_LINES) lines.push('  ...(more arguments not shown)');
  const requestId = String(requestDigest).slice(0, 12);
  return { title: action ? `Confirm sensitive action: ${visible(action, 40)}` : `Approve ${visible(tool, 80)}?`, lines, requestId };
}
