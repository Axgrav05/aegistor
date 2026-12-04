// SPDX-License-Identifier: Apache-2.0
// "Connect an agent" (locked decision 2). Pure logic: no I/O, no clock (callers pass `now`).
// Agent records live INSIDE the encrypted vault state, so they sync end to end and the server never sees them.
// Guarantees enforced here, not only in the UI:
//  - a policy always comes from a template (or the bounded custom builder); nothing broader than the chosen
//    template can be granted, and delete (write:delete / delete_expense) can NEVER be granted to an agent;
//  - an expiry is REQUIRED, in the future and at most 366 days out;
//  - the key is a PUBLIC Ed25519 JWK (private material is rejected);
//  - revocation is a tombstone that wins every merge, so a stale device cannot resurrect an agent.
import {
  SCOPES, TOOL_SCOPE, KNOWN_TOOLS, validatePolicy, evaluate, readOnly, buildPolicy, parseInstant,
} from '../../../packages/agent-policy/src/index.js';
import { validateEd25519PublicKey } from '../../../packages/agent-identity/src/key.js';

export const MAX_ACTIVE_AGENTS = 20;
export const MAX_AGENT_RECORDS = 100; // active + revoked tombstones
export const MIN_EXPIRY_MS = 60 * 60 * 1000;
export const MAX_EXPIRY_MS = 366 * 24 * 60 * 60 * 1000;
/** An agent that calls the server directly stays trusted there until AGENT_KEYS is re-set and redeployed, so it gets a shorter ceiling. */
export const MAX_DIRECT_EXPIRY_MS = 90 * 24 * 60 * 60 * 1000;
const LABEL_MAX = 120;
// Control, bidi-override, zero-width, line/paragraph separator and invisible Unicode "tag" characters. Any of these
// can make a label display differently from what it is (or hide text in it), so they are refused outright.
// eslint-disable-next-line no-control-regex
const LABEL_SCRIPTS = Object.freeze([
  /\p{scx=Latin}/u, /\p{scx=Cyrillic}/u, /\p{scx=Greek}/u, /\p{scx=Armenian}/u, /\p{scx=Hebrew}/u, /\p{scx=Arabic}/u,
  /\p{scx=Devanagari}/u, /\p{scx=Thai}/u, /\p{scx=Hangul}/u, /[\p{scx=Han}\p{scx=Hiragana}\p{scx=Katakana}]/u,
]);
/** Letters must come from ONE writing system (e.g. Latin with a Cyrillic look-alike is refused). Digits, spaces and punctuation are free. */
const singleScript = (label) => { const letters = [...label].filter((c) => /\p{L}/u.test(c)); return letters.length === 0 || LABEL_SCRIPTS.some((re) => letters.every((c) => re.test(c))); };
const LABEL_BAD_RE = /[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]|[\u{E0000}-\u{E007F}]/u;
const X_RE = /^[A-Za-z0-9_-]{43}$/;
const AGENT_ID_RE = /^[a-z0-9][a-z0-9-]{0,63}$/;
const THUMB_RE = /^[A-Za-z0-9_-]{43}$/;

/**
 * The only scopes an agent may ever hold. write:delete is deliberately absent (human only). write:receipt is absent too:
 * vault receipts are human-confirmed records tied to the amount (locked decision 6), so an agent cannot attach one.
 */
const NEVER_FOR_AGENTS = Object.freeze(['write:delete', 'write:receipt']);
export const GRANTABLE_SCOPES = Object.freeze(SCOPES.filter((s) => !NEVER_FOR_AGENTS.includes(s)));
const GRANTABLE_TOOLS = Object.freeze(KNOWN_TOOLS.filter((t) => !['delete_expense', 'link_receipt'].includes(t)));

export const AGENT_TEMPLATES = Object.freeze([
  { id: 'read_only', title: 'Read only', description: 'Can read totals and expenses. Cannot change or export anything.' },
  { id: 'log_expenses', title: 'Log expenses', description: 'Read plus add new expenses (capped per hour and in total). Cannot edit, delete, export or attach receipts.' },
  { id: 'everything_except_delete', title: 'Everything except delete', description: 'Read, add, edit and export. Edits and exports each need your approval. Delete and receipts are never allowed.' },
  { id: 'custom', title: 'Custom', description: 'Pick the scopes yourself. Delete is never available.' },
]);
const TEMPLATE_IDS = AGENT_TEMPLATES.map((t) => t.id);

export class AgentError extends Error {
  /** @param {'INVALID'|'BAD_KEY'|'DUPLICATE_KEY'|'LIMIT'|'NOT_FOUND'|'BAD_STATE'} code */
  constructor(code, message) { super(message ?? code); this.name = 'AgentError'; this.code = code; }
}
const bad = (code, msg) => { throw new AgentError(code, msg); };
const isObj = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);

const toB64u = (bytes) => btoa(String.fromCharCode(...bytes)).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
const fromB64u = (s) => Uint8Array.from(atob(s.replaceAll('-', '+').replaceAll('_', '/') + '='.repeat((4 - (s.length % 4)) % 4)), (c) => c.charCodeAt(0));

/**
 * Accepts a pasted public JWK (object or JSON text) or the bare 43 character base64url `x`.
 * Rejects private material and anything that is not a canonical 32 byte Ed25519 public key.
 * @returns {{kty:'OKP', crv:'Ed25519', x:string}}
 */
export function parsePublicKey(input) {
  let v = input;
  if (typeof v === 'string') {
    const s = v.trim();
    if (X_RE.test(s)) v = { kty: 'OKP', crv: 'Ed25519', x: s };
    else { try { v = JSON.parse(s); } catch { bad('BAD_KEY', 'The key is not valid JSON.'); } }
  }
  if (!isObj(v)) bad('BAD_KEY', 'Paste an Ed25519 public key (JWK).');
  if ('d' in v || 'p' in v || 'q' in v || 'k' in v) bad('BAD_KEY', 'That looks like a PRIVATE key. Paste only the public key.');
  if (v.kty !== 'OKP' || v.crv !== 'Ed25519' || typeof v.x !== 'string' || !X_RE.test(v.x)) bad('BAD_KEY', 'The key must be an Ed25519 public JWK.');
  let raw;
  try { raw = fromB64u(v.x); } catch { bad('BAD_KEY', 'The key is not valid base64url.'); }
  if (raw.length !== 32 || toB64u(raw) !== v.x) bad('BAD_KEY', 'The key is not a canonical 32 byte Ed25519 key.');
  return { kty: 'OKP', crv: 'Ed25519', x: v.x };
}

/** RFC 7638 JWK thumbprint (SHA-256), base64url. Used as the key id and to reject re-adding the same key. */
export async function keyThumbprint(jwk) {
  const canon = `{"crv":"Ed25519","kty":"OKP","x":"${jwk.x}"}`;
  return toB64u(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(canon))));
}

const slug = (label) => {
  const s = String(label).toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 40).replace(/-+$/, '');
  return s || 'agent';
};

/** Normalises an https origin (no userinfo, path, query or fragment) or throws. Optional field. */
export function parseSignatureAgent(v) {
  if (v === undefined || v === null || v === '') return null;
  let u;
  try { u = new URL(String(v).trim()); } catch { bad('INVALID', 'Agent address must be an https URL.'); }
  if (u.protocol !== 'https:' || u.username || u.password || u.search || u.hash || (u.pathname !== '/' && u.pathname !== '')) bad('INVALID', 'Agent address must be a plain https origin such as https://agent.example');
  return u.origin;
}

/**
 * Required expiry: an ISO 8601 instant WITH timezone, between 1 hour and 366 days from now.
 * @returns {string} normalised UTC ISO string
 */
export function parseExpiry(expiresAt, now) {
  if (typeof expiresAt !== 'string') bad('INVALID', 'An expiry is required.');
  const ms = parseInstant(expiresAt);
  if (!Number.isFinite(ms)) bad('INVALID', 'The expiry must be a date and time with a time zone.');
  if (ms < now + MIN_EXPIRY_MS) bad('INVALID', 'The expiry must be at least an hour from now.');
  if (ms > now + MAX_EXPIRY_MS) bad('INVALID', 'The expiry can be at most a year from now.');
  return new Date(ms).toISOString();
}

/**
 * Builds a validated policy for a template. Never grants delete.
 * @param {{template:string, agentId:string, label:string, expiresAt:string, scopes?:string[], filters?:object, limits?:object}} o
 * @returns {{ok:boolean, errors:string[], policy:object|null}}
 */
export function buildAgentPolicy(o) {
  const { template, agentId, label, expiresAt } = o;
  const common = { agentId, label, expiresAt };
  let r;
  if (template === 'read_only') r = readOnly({ ...common, filters: o.filters, limits: o.limits });
  else if (template === 'log_expenses') {
    r = buildPolicy({
      ...common, scopes: ['read:summary', 'read:expenses', 'write:append'], allowedTools: ['get_budget_status', 'list_expenses', 'add_expense'],
      requireApproval: [], filters: o.filters, limits: o.limits,
    });
  }
  else if (template === 'everything_except_delete') {
    r = buildPolicy({
      ...common,
      scopes: [...GRANTABLE_SCOPES],
      allowedTools: [...GRANTABLE_TOOLS],
      requireApproval: ['write:edit', 'export'],
      filters: o.filters, limits: o.limits,
    });
  } else if (template === 'custom') {
    const scopes = o.scopes;
    if (!Array.isArray(scopes) || scopes.length === 0) return { ok: false, errors: ['choose at least one scope'], policy: null };
    if (scopes.some((s) => typeof s !== 'string' || !GRANTABLE_SCOPES.includes(s))) return { ok: false, errors: ['a scope is not grantable to agents'], policy: null };
    const uniq = [...new Set(scopes)];
    const tools = GRANTABLE_TOOLS.filter((t) => uniq.includes(TOOL_SCOPE[t]));
    r = buildPolicy({
      ...common, scopes: uniq, allowedTools: tools,
      requireApproval: ['write:edit', 'export'].filter((s) => uniq.includes(s)),
      filters: o.filters, limits: o.limits,
    });
  } else return { ok: false, errors: ['unknown template'], policy: null };
  if (!r.ok) return r;
  // Defence in depth: whatever the builder produced, delete and receipt attachment can never be present.
  if (r.policy.scopes.some((s) => NEVER_FOR_AGENTS.includes(s)) || r.policy.allowedTools.some((t) => ['delete_expense', 'link_receipt'].includes(t))) return { ok: false, errors: ['delete and receipts cannot be granted to an agent'], policy: null };
  return r;
}

/** Strict structural check used when decoding state and after merges. Throws AgentError('BAD_STATE'). */
export function validateAgentRecord(r) {
  const f = (m) => bad('BAD_STATE', `bad agent record: ${m}`);
  if (!isObj(r)) f('not an object');
  const keys = ['agentId', 'label', 'publicKey', 'keyid', 'signatureAgent', 'template', 'policy', 'createdAt', 'updatedAt', 'revokedAt'];
  for (const k of Object.keys(r)) if (!keys.includes(k)) f(`unknown key ${k}`);
  if (typeof r.agentId !== 'string' || !AGENT_ID_RE.test(r.agentId)) f('agentId');
  if (typeof r.label !== 'string' || r.label.length < 1 || r.label.length > LABEL_MAX || LABEL_BAD_RE.test(r.label)) f('label');
  try { parsePublicKey(r.publicKey); } catch { f('publicKey'); }
  if (!isObj(r.publicKey) || Object.keys(r.publicKey).length !== 3) f('publicKey shape');
  if (typeof r.keyid !== 'string' || !THUMB_RE.test(r.keyid)) f('keyid');
  if (r.signatureAgent !== null) { try { if (parseSignatureAgent(r.signatureAgent) !== r.signatureAgent) f('signatureAgent'); } catch { f('signatureAgent'); } }
  if (!TEMPLATE_IDS.includes(r.template)) f('template');
  if (!Number.isSafeInteger(r.createdAt) || !Number.isSafeInteger(r.updatedAt) || r.updatedAt < r.createdAt) f('timestamps');
  if (r.revokedAt !== null && (!Number.isSafeInteger(r.revokedAt) || r.revokedAt < r.createdAt)) f('revokedAt');
  const v = validatePolicy(r.policy);
  if (!v.ok) f('policy');
  if (r.policy.agentId !== r.agentId || r.policy.label !== r.label) f('policy identity');
  if (r.policy.scopes.some((s) => NEVER_FOR_AGENTS.includes(s)) || r.policy.allowedTools.some((t) => ['delete_expense', 'link_receipt'].includes(t))) f('policy grants delete or receipts');
  return r;
}

export const emptyAgents = () => [];

export function agentStatus(rec, now) {
  if (rec.revokedAt !== null) return 'revoked';
  return Date.parse(rec.policy.expiresAt) <= now ? 'expired' : 'active';
}

/**
 * Connect an agent: returns a NEW state plus the record. The caller is responsible for requiring a fresh
 * 'agent_permission' step-up first (app.js does).
 * @param {{agents?: object[]}} state
 * @param {{label:string, publicKey:any, template:string, expiresAt:string, signatureAgent?:string, scopes?:string[], filters?:object, limits?:object}} input
 * @param {{now?: () => number}} [deps]
 */
export async function connectAgent(state, input, { now = Date.now } = {}) {
  if (!isObj(input)) bad('INVALID', 'missing details');
  const t = now();
  const label = typeof input.label === 'string' ? input.label.trim() : '';
  if (label.length < 1 || label.length > LABEL_MAX) bad('INVALID', 'Give the agent a name (up to 120 characters).');
  if (LABEL_BAD_RE.test(label)) bad('INVALID', 'The name cannot contain control, invisible or direction-changing characters.');
  if (!singleScript(label)) bad('INVALID', 'Use letters from one writing system only, so the name cannot imitate another.');
  if (!TEMPLATE_IDS.includes(input.template)) bad('INVALID', 'Choose a permission level.');
  const publicKey = parsePublicKey(input.publicKey);
  const keyCheck = validateEd25519PublicKey(publicKey.x);
  if (!keyCheck.ok) bad('BAD_KEY', 'That is not a valid Ed25519 public key (it is malformed, or a weak key that would let others forge its signatures).');
  const expiresAt = parseExpiry(input.expiresAt, t);
  const signatureAgent = parseSignatureAgent(input.signatureAgent);
  if (signatureAgent !== null && Date.parse(expiresAt) > t + MAX_DIRECT_EXPIRY_MS) bad('INVALID', 'An agent that calls your server directly can last at most 90 days, because the server keeps trusting its key until you redeploy.');
  const agents = state.agents ?? [];
  const active = agents.filter((a) => agentStatus(a, t) === 'active').length;
  if (active >= MAX_ACTIVE_AGENTS) bad('LIMIT', 'Too many active agents. Revoke one first.');
  if (agents.length >= MAX_AGENT_RECORDS) bad('LIMIT', 'Too many agent records.');
  const keyid = await keyThumbprint(publicKey);
  if (agents.some((a) => a.keyid === keyid)) bad('DUPLICATE_KEY', 'That key is already connected (or was, and was revoked). Create a new key for a new connection.');
  const agentId = `${slug(label)}-${keyid.slice(0, 6).toLowerCase().replace(/[^a-z0-9]/g, 'x')}`;
  if (agents.some((a) => a.agentId === agentId)) bad('DUPLICATE_KEY', 'An agent with that name and key already exists.');
  const built = buildAgentPolicy({ template: input.template, agentId, label, expiresAt, scopes: input.scopes, filters: input.filters, limits: input.limits });
  if (!built.ok) bad('INVALID', built.errors.join('; '));
  const agent = { agentId, label, publicKey, keyid, signatureAgent, template: input.template, policy: built.policy, createdAt: t, updatedAt: t, revokedAt: null };
  validateAgentRecord(agent);
  return { state: { ...state, agents: [...agents, agent] }, agent };
}

/** Revoke is idempotent and only ever tightens, so it needs no step-up. Keeps a tombstone. */
export function revokeAgent(state, agentId, { now = Date.now } = {}) {
  const agents = state.agents ?? [];
  const cur = agents.find((a) => a.agentId === agentId);
  if (!cur) bad('NOT_FOUND', 'No such agent.');
  if (cur.revokedAt !== null) return { state, agent: cur };
  const t = Math.max(now(), cur.updatedAt);
  const next = { ...cur, revokedAt: t, updatedAt: t };
  return { state: { ...state, agents: agents.map((a) => (a.agentId === agentId ? next : a)) }, agent: next };
}

/** Display list: status included, newest first. */
export function listAgents(state, { now = Date.now } = {}) {
  const t = now();
  return (state.agents ?? []).map((a) => ({ ...a, status: agentStatus(a, t) })).sort((x, y) => y.createdAt - x.createdAt || (x.agentId < y.agentId ? -1 : 1));
}

/**
 * The decision the local bridge uses. Unknown, revoked or expired agents are denied before the policy engine runs.
 * @param {{agents?: object[]}} state
 * @param {string} agentId
 * @param {object} request agent-policy request WITHOUT `now`
 * @param {{writesThisHour:number, writesTotal:number}} counters
 */
export function decideForAgent(state, agentId, request, counters, { now = Date.now } = {}) {
  const rec = (state.agents ?? []).find((a) => a.agentId === agentId);
  if (!rec) return { decision: 'deny', reason: 'unknown agent', ruleId: 'agent-unknown' };
  const t = now();
  if (rec.revokedAt !== null) return { decision: 'deny', reason: 'agent was revoked', ruleId: 'agent-revoked' };
  if (Date.parse(rec.policy.expiresAt) <= t) return { decision: 'deny', reason: 'agent access expired', ruleId: 'agent-expired' };
  return evaluate(rec.policy, { ...request, now: t }, counters);
}

/**
 * The AGENT_KEYS secret for the Worker (static allowlist, locked decision 7). Only ACTIVE agents that declared a
 * signature-agent origin appear. Revoking here is immediate for the local bridge; the Worker keeps trusting an
 * agent until this secret is re-set and redeployed.
 * @returns {Record<string, {keyid:string, publicKey:object, expires:number}[]>}
 */
export function agentKeysSecret(state, { now = Date.now } = {}) {
  const t = now();
  const out = {};
  for (const a of state.agents ?? []) {
    if (a.signatureAgent === null || agentStatus(a, t) !== 'active') continue;
    (out[a.signatureAgent] ??= []).push({ keyid: a.keyid, publicKey: { ...a.publicKey }, expires: Math.floor(Date.parse(a.policy.expiresAt) / 1000) });
  }
  return out;
}

const order = (x, y) => (x.updatedAt !== y.updatedAt ? x.updatedAt - y.updatedAt : (JSON.stringify(x) < JSON.stringify(y) ? -1 : JSON.stringify(x) > JSON.stringify(y) ? 1 : 0));

/**
 * Union by agentId. The newer record wins, EXCEPT that a revocation anywhere is permanent (earliest revokedAt kept).
 * Commutative, associative and idempotent, so every device converges.
 */
export function mergeAgents(a = [], b = []) {
  const by = new Map();
  for (const r of [...a, ...b]) {
    const c = by.get(r.agentId);
    if (!c) { by.set(r.agentId, r); continue; }
    const base = order(r, c) >= 0 ? r : c;
    const revs = [r.revokedAt, c.revokedAt].filter((v) => v !== null);
    by.set(r.agentId, { ...base, revokedAt: revs.length ? Math.min(...revs) : null });
  }
  if (by.size > MAX_AGENT_RECORDS) bad('LIMIT', 'too many agent records');
  return [...by.values()].sort((x, y) => (x.agentId < y.agentId ? -1 : x.agentId > y.agentId ? 1 : 0));
}

/** Decode helper: validates an array of records (and uniqueness). */
export function decodeAgents(v) {
  if (v === undefined) return [];
  if (!Array.isArray(v) || v.length > MAX_AGENT_RECORDS) bad('BAD_STATE', 'bad agents list');
  const ids = new Set();
  const keys = new Set();
  for (const r of v) {
    validateAgentRecord(r);
    if (ids.has(r.agentId) || keys.has(r.keyid)) bad('BAD_STATE', 'duplicate agent');
    ids.add(r.agentId); keys.add(r.keyid);
  }
  return v;
}
