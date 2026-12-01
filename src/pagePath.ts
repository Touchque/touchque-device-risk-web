// src/pagePath.ts
// The page an identification comes from (3.3.0): a label the brand sets
// (`data-page`, a form's `data-touchque-page`, `identify({ page })`) or the
// page's own path, cleaned in the browser before it is sent.
//
// Only `location.pathname` is read: never the query string, the fragment,
// the full address, the title or the referrer. Each part of the path that
// looks like an email, a number, an ID or a token is replaced by a
// placeholder (`:email`, `:n`, `:id`, `:token`); at most 6 parts and 128
// characters are kept. Touchque's server cleans the path again with the same
// rules and never trusts the browser's copy.
//
// A port of the reference implementation in the Device risk pages contract
// (2026-12-01, revision 2); the shared vectors
// (sdks/fixtures/device-risk-page-vectors.json) pin every rule.

import { logWarn } from './log';

/** The workspace's page tracking (Device risk → Settings), from Touchque's challenge answer. */
export type DeviceRiskPageMode = 'path' | 'label_only' | 'off';
/** Where a report's page came from: a label the brand set, or the cleaned path. */
export type DeviceRiskPageSource = 'label' | 'path';

/** A page label: lowercase ASCII letters, digits and `_ . / -`, 1 to 48 characters, starting with a letter or digit. */
export const PAGE_LABEL_PATTERN = /^[a-z0-9][a-z0-9_./-]{0,47}$/;

const PLACEHOLDERS = new Set([':email', ':n', ':id', ':token', ':more']);
const MAX_SEGMENTS = 6;
const MAX_PATH = 128;
const MAX_SEGMENT = 64;
const MAX_INPUT = 2048;
const MAX_SERVER_INPUT = 512;
/** A segment right after one of these words is a secret or a personal value: it becomes :token. Paths only. */
const SECRET_AFTER = new Set([
  'reset', 'password-reset', 'reset-password', 'verify', 'confirm', 'magic', 'magic-link',
  'invite', 'activate', 'token', 'unsubscribe', 'login-link',
]);
const PAGE_MODES: readonly DeviceRiskPageMode[] = ['path', 'label_only', 'off'];

const cp = (s: string) => [...s].length;
const mixedToken = (x: string) => cp(x) >= 12 && /\p{L}/u.test(x) && /\p{Nd}/u.test(x);
/** Mixed case like a random token (checked on the text before lowercasing). */
const caseMixed = (k: string) => {
  if (cp(k) < 10) return false;
  const up = (k.match(/\p{Lu}/gu) || []).length;
  const lo = (k.match(/\p{Ll}/gu) || []).length;
  return up >= 3 && lo >= 3 && up * 4 >= up + lo;
};

/**
 * @internal One path segment, already percent-decoded (browser) or as received (server). null: dropped.
 * `label: true` checks a label part (rule j per `-_.` word instead of the whole part).
 */
export function normalizeSegment(raw: string, { label = false }: { label?: boolean } = {}): string | null {
  if (PLACEHOLDERS.has(raw)) return raw; // a
  const k = raw.normalize('NFKC'); // b
  const s = k.toLowerCase().normalize('NFKC');
  if (s === '' || s === '.' || s === '..') return null; // c
  if (s.includes('@')) return ':email'; // d
  if (/[^\p{L}\p{M}\p{N}._~-]/u.test(s) || /\p{Default_Ignorable_Code_Point}/u.test(s)) return ':token'; // e
  if (/\p{M}{3,}/u.test(s)) return ':token'; // e2
  if (/^[0-9a-f]{8}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{12}$/.test(s)) return ':id'; // f
  if (/^\p{Nd}+$/u.test(s)) return cp(s) >= 3 ? ':n' : s; // g
  if (/^[0-9a-f]{16,}$/.test(s)) return ':token'; // h
  if (cp(s) > MAX_SEGMENT) return ':token'; // i
  if (label ? s.split(/[-_.]/).some(mixedToken) : mixedToken(s)) return ':token'; // j
  if (/\p{Nd}{3,}/u.test(s)) return ':n'; // k
  const digits = (s.match(/\p{Nd}/gu) || []).length;
  if (digits >= 3 && /\p{L}/u.test(s)) return ':token'; // j2
  if (digits >= 5) return ':n'; // k2
  if (caseMixed(k)) return ':token'; // j3
  if (s.startsWith('eyj') && cp(s) >= 16) return ':token'; // l
  return s; // m
}

const small = (x: string) => x === ':n' || /^\p{Nd}{1,2}$/u.test(x);

/** @internal The segments joined, at most 6 segments and 128 code points ('/' for none). */
export function assemble(segments: Array<string | null>): string {
  let out = segments.filter((x): x is string => x !== null);
  // 3 or more numeric segments in a row (a split phone number or date): all :n.
  for (let i = 0; i < out.length;) {
    let j = i;
    while (j < out.length && small(out[j])) j += 1;
    if (j - i >= 3) for (let m = i; m < j; m += 1) out[m] = ':n';
    i = Math.max(j, i + 1);
  }
  // The segment after a secret-bearing word: :token (a placeholder is kept).
  out = out.map((x, i) => (i > 0 && SECRET_AFTER.has(out[i - 1]) && !PLACEHOLDERS.has(x) ? ':token' : x));
  if (out.length > MAX_SEGMENTS) out = [...out.slice(0, MAX_SEGMENTS - 1), ':more'];
  const text = (xs: string[]) => `/${xs.join('/')}`;
  if (cp(text(out)) > MAX_PATH) {
    const body = out[out.length - 1] === ':more' ? out.slice(0, -1) : out.slice();
    while (body.length && cp(text([...body, ':more'])) > MAX_PATH) body.pop();
    out = [...body, ':more'];
  }
  return text(out);
}

/**
 * The page's path as the tag sends it: `location.pathname` with everything that looks like an email, a
 * number, an ID or a token replaced (`/orders/12345` → `/orders/:n`), or null when there is no string.
 */
export function cleanPagePath(pathname: unknown): string | null {
  if (typeof pathname !== 'string') return null;
  let p = pathname;
  const cut = p.search(/[?#]/);
  if (cut >= 0) p = p.slice(0, cut);
  if (p.length > MAX_INPUT) p = p.slice(0, MAX_INPUT);
  const segs = p.split('/').filter((s) => s !== '').map((s) => {
    let d: string;
    try { d = decodeURIComponent(s); } catch { return ':token'; }
    return normalizeSegment(d);
  });
  return assemble(segs);
}

/** @internal Touchque's server-side cleaning (no decoding), for the tests' idempotence check. */
export function serverPagePath(pg: unknown): string | null {
  if (typeof pg !== 'string' || pg.length === 0 || pg.length > MAX_SERVER_INPUT || pg[0] !== '/') return null;
  let p = pg;
  const cut = p.search(/[?#]/);
  if (cut >= 0) p = p.slice(0, cut);
  return assemble(p.split('/').filter((s) => s !== '').map((x) => normalizeSegment(x)));
}

/**
 * Is this a page label (`checkout-login`, `account/settings`, `sign-in-step-2`)? Lowercase ASCII, 1 to 48
 * characters, and nothing the path cleaning would mask: no run of 3 digits, no UUID, no token-like word.
 */
export function isPageLabel(value: unknown): value is string {
  if (typeof value !== 'string' || !PAGE_LABEL_PATTERN.test(value)) return false;
  const parts = value.split('/');
  if (!parts.every((part) => part !== '' && normalizeSegment(part, { label: true }) === part)) return false;
  let run = 0;
  for (const part of parts) {
    run = /^[0-9]{1,2}$/.test(part) ? run + 1 : 0;
    if (run >= 3) return false;
  }
  return true;
}

/** @internal The page mode of Touchque's challenge answer; anything else is unknown (null). */
export function pageModeOf(value: unknown): DeviceRiskPageMode | null {
  return PAGE_MODES.includes(value as DeviceRiskPageMode) ? (value as DeviceRiskPageMode) : null;
}

export interface ResolvePageInput {
  /** The form's `data-touchque-page` (tag only). */
  form?: unknown;
  /** `identify({ page })`, `collect({ page })`, `refresh(purpose, page)`, `value(purpose, page)`. */
  explicit?: unknown;
  /** The script tag's `data-page`. */
  script?: unknown;
  /** `location.pathname`, read when identify() is called (before the challenge, never after the wait). */
  pathname?: unknown;
  /** The challenge answer's page mode; null when unknown. */
  pageMode?: DeviceRiskPageMode | null;
  /** false when the integrator turned the automatic path off (`data-page-path="off"`, `pagePath: false`). */
  pagePath?: boolean;
}

/** @internal Which page a report carries (contract precedence: form, explicit, script, then the path). */
export function resolvePage({
  form = null, explicit = null, script = null, pathname = null, pageMode = null, pagePath = true,
}: ResolvePageInput): { pg: string | null; pgs: DeviceRiskPageSource | null } {
  if (pageMode === 'off') return { pg: null, pgs: null };
  for (const label of [form, explicit, script]) {
    if (label !== null && label !== undefined && isPageLabel(label)) return { pg: label, pgs: 'label' };
  }
  if (pagePath !== false && pageMode === 'path') {
    const p = cleanPagePath(pathname);
    if (p !== null) return { pg: p, pgs: 'path' };
  }
  return { pg: null, pgs: null };
}

/** Distinct bad values already warned about (kept in memory only, never logged), bounded. */
const warned = new Set<unknown>();
const MAX_WARNED = 64;

/**
 * @internal One console warning per distinct invalid label (through setTouchqueLogger). The warning names the
 * problem and the length only: a rejected value may carry exactly the personal data a label must not.
 */
export function warnBadLabel(value: unknown, what = 'page label'): void {
  if (value === null || value === undefined || warned.has(value) || warned.size >= MAX_WARNED) return;
  warned.add(value);
  const why = typeof value === 'string' ? `not a valid label, ${cp(value)} characters` : 'not a string';
  logWarn(`Touchque: ${what} ignored (${why})`);
}

/** @internal The label if valid; otherwise a warning (without the value) and null. */
export function validLabel(value: unknown, what?: string): string | null {
  if (value === null || value === undefined) return null;
  if (isPageLabel(value)) return value;
  warnBadLabel(value, what);
  return null;
}
