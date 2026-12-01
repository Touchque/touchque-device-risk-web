// src/deviceRiskTag.ts
// The one-line install of Device risk: a script tag on your sign-in, sign-up,
// password-reset or approval page, and one line on your server.
//
//   <script src="https://cdn.touchque.com/device/v2.0.0/script.js" data-site-key="tqpk_…" data-purpose="sign_in"
//           integrity="sha384-…" crossorigin="anonymous" referrerpolicy="no-referrer" async></script>
//
//   const verdict = await tq.deviceRisk.check(req.body.touchque_request_id, { event: 'sign_in', externalUsername });
//
// When the page loads, the tag identifies the browser (deviceRisk.identify)
// and puts the requestId into a hidden `touchque_request_id` field of every
// form on the page, forms added later included. A form's own
// `data-touchque-purpose` attribute wins over the tag's `data-purpose`
// (default sign_in). Touchque accepts an identification for 15 minutes and
// for one account: the tag takes a new one after 10 minutes (when the page
// is visible again, for a tab left open) and a second after each submit (a
// single-page app's next attempt may be another account).
//
// When a form is sent, the tag adds how the pointer and the fingers moved on
// the page to the field, after the requestId and a dot: 18 characters of
// counts (pointerSummary.ts: presses on a pointer that jumped there, how long
// presses and taps lasted, how straight long strokes were), never a position
// or a path. Your server passes the field as it is; Touchque's risk engine
// weighs it (device_pointer_synthetic, only ever a step-up). Since 2.3.0 a
// second dot follows with 17 characters of how the page was typed into and
// clicked (inputSummary.ts: key presses, text with no key press, how even
// the typing was, presses on the exact middle of a button, pauses between
// actions), never a key or a character (device_input_synthetic, a step-up at
// most; the dashboard names the kind of bot). `data-pointer="off"` on the
// tag leaves both out.
//
// Since 3.2.0 the field keeps its format, and what the page finds after the
// identification goes to Touchque on its own (late evidence: an AI agent's
// marks, CDP clicks and typing; agentMarks.ts): while the page is open, and
// once more when a form is sent (deviceRisk.flush). A form sent with no press,
// tap or key from the person since the page loaded was sent by a script
// (scripted_click).
//
// Since 3.3.0 each identification says which page it comes from: a form's
// `data-touchque-page` label, else the tag's `data-page`, else the page's
// path cleaned in the browser (pagePath.ts), when the workspace's page
// tracking allows paths (Touchque says so in its challenge answer) and
// `data-page-path="off"` is not on the tag. A single-page app gets one
// identification per (purpose, page): at most 4 pages per purpose are kept,
// only the newest one is refreshed, and a new page's identification starts
// when its form is focused or sent (at most one every 5 seconds per purpose);
// until then, and past these limits, a form gets the newest value of its
// purpose. The first identification takes the label every form of the page's
// purpose shares (the tag waits for the parser to reach the forms, when it
// runs before that), and it does not use up the 5 seconds. A line keyed by a
// path is refreshed only while the page is on that path. A line whose
// identification failed is tried again when its form is focused or added (at
// most once every 5 seconds). The tag never patches `history` and never
// listens to `popstate`.
//
// Single-page apps read `window.TouchqueDevice`: `ready` (the first
// identification, or null), `value()` (what to send now: the requestId and
// the pointer summary), `requestId`, `page`, `refresh()`, and the
// `touchque:device` event on document after each new identification.
//
// Nothing on the page is trusted: requestIds are made only by Touchque's
// server, used once, bound to your site's origin and to 15 minutes, and your
// server reads the verdict by requestId (the risk engine decides). A page
// without the tag, or with it blocked (ad blockers do that to honest people
// too), sends no requestId: your server's check still answers, with
// device_identification_missing, which only ever asks for a step-up.

import { createDeviceRisk, DEVICE_RISK_PURPOSES, REPORT_TAG_VERSION } from './deviceRisk';
import type { DeviceRisk, DeviceRiskIdentification, DeviceRiskIdentifyOptions, DeviceRiskPurpose } from './deviceRisk';
import { logWarn, errorText, setTouchqueLogger } from './log';
import { startPointerSummary } from './pointerSummary';
import type { PointerSummaryProbe } from './pointerSummary';
import { startInputSummary } from './inputSummary';
import type { InputSummaryProbe } from './inputSummary';
import { addPageMark, startAgentMarks, trustedInputSeen } from './agentMarks';
import { cleanPagePath, validLabel } from './pagePath';
import type { DeviceRiskPageMode, DeviceRiskPageSource } from './pagePath';

/** The hidden form field the tag fills; your server passes it to deviceRisk.check. */
export const REQUEST_ID_FIELD = 'touchque_request_id';
/** A form's own page purpose (sign_in, sign_up, password_reset, approval). */
export const FORM_PURPOSE_ATTRIBUTE = 'data-touchque-purpose';
/** The script tag's page label (3.3.0): `data-page="checkout-login"`. */
export const PAGE_ATTRIBUTE = 'data-page';
/** On the script tag (3.3.0): `data-page-path="off"` never sends the automatic path. */
export const PAGE_PATH_ATTRIBUTE = 'data-page-path';
/** A form's own page label (3.3.0): wins over the tag's `data-page`. */
export const FORM_PAGE_ATTRIBUTE = 'data-touchque-page';
/** The event on document after each new identification. */
export const DEVICE_EVENT = 'touchque:device';
/** Touchque accepts an identification for 15 minutes: a new one after 10. */
export const REFRESH_AFTER_MS = 10 * 60 * 1000;
/** After a submit, a new identification for the next attempt (a single-page app). */
export const AFTER_SUBMIT_MS = 1000;
/** Pages kept per purpose in one tab (3.3.0); the least recently used goes first. */
export const MAX_PAGE_SLOTS = 4;
/** A new page's identification starts at most once per this many milliseconds per purpose (3.3.0). */
export const NEW_PAGE_EVERY_MS = 5000;
export const DEVICE_TAG_VERSION = REPORT_TAG_VERSION;

export interface DeviceRiskTagOptions {
  /** Your workspace's public site key (`tqpk_…`, dashboard → Device risk → Settings). */
  siteKey: string;
  /** The page, for forms without `data-touchque-purpose`. Default `sign_in`. */
  purpose?: DeviceRiskPurpose;
  /** Touchque's API, default `https://api.touchque.com`. */
  apiBaseUrl?: string;
  /** Send how the pointer and the fingers moved, and how the page was typed into (counts only). Default true. */
  pointer?: boolean;
  /** A page label for forms without `data-touchque-page` (3.3.0, `data-page`). Invalid: ignored with a warning. */
  page?: string;
  /** false never sends the automatic cleaned path (3.3.0, `data-page-path="off"`). Default true. */
  pagePath?: boolean;
}

export interface TouchqueDevice {
  /** The first identification for the page's purpose, or null when Touchque could not be reached or refused (logged to the console). */
  readonly ready: Promise<DeviceRiskIdentification | null>;
  /** The current requestId for the page's purpose; null until ready, or after a failure. */
  readonly requestId: string | null;
  /** The current visitorId for the page's purpose. Never trust it on the page. */
  readonly visitorId: string | null;
  /** The page the tag uses now for the page's own purpose: a label or a cleaned path, null for none (3.3.0). */
  readonly page: string | null;
  /** What to send to your server now (the form field's value): the requestId, then the pointer and input summaries after dots; null until ready. */
  value(purpose?: DeviceRiskPurpose, page?: string): string | null;
  /** A new identification now (for the page's purpose, or the one given; for the page label given), and the forms updated. */
  refresh(purpose?: DeviceRiskPurpose, page?: string): Promise<DeviceRiskIdentification | null>;
  /** Fills forms the tag cannot see (inside a shadow root you own). */
  attach(root: ParentNode): void;
  /** Stops watching the page (tests, a page that unmounts the sign-in). */
  stop(): void;
  readonly version: string;
}

/** One identification line: a purpose on one page (`pageKey`: `l:<label>`, `p:<cleaned path>` or `""`). */
interface Slot {
  purpose: DeviceRiskPurpose;
  pageKey: string;
  /** `${purpose}|${pageKey}` */
  id: string;
  current: DeviceRiskIdentification | null;
  at: number;
  pending: Promise<DeviceRiskIdentification | null> | null;
  timer: ReturnType<typeof setTimeout> | null;
  stale: boolean;
  /** When its last identification failed (null: it did not), for a later try. */
  failedAt: number | null;
  /** When it was last used (a counter): the least recently used goes first. */
  used: number;
}

export interface DeviceRiskTagDeps {
  win?: Window;
  deviceRisk?: Pick<DeviceRisk, 'identify'> & Partial<Pick<DeviceRisk, 'flush'>>;
  now?: () => number;
  pointer?: PointerSummaryProbe | null;
  input?: InputSummaryProbe | null;
}

const isPurpose = (v: unknown): v is DeviceRiskPurpose => DEVICE_RISK_PURPOSES.includes(v as DeviceRiskPurpose);
const slotId = (purpose: DeviceRiskPurpose, pageKey: string) => `${purpose}|${pageKey}`;

/** Starts the tag's work on this page. Never throws. */
export function installDeviceRiskTag(options: DeviceRiskTagOptions, deps: DeviceRiskTagDeps = {}): TouchqueDevice {
  const win = deps.win ?? window;
  const doc = win.document;
  const now = deps.now ?? (() => Date.now());
  const risk = deps.deviceRisk ?? createDeviceRisk(win);
  // Watching for AI agents and CDP input (createDeviceRisk starts it too; once per window).
  startAgentMarks(win);
  const pagePurpose: DeviceRiskPurpose = isPurpose(options.purpose) ? options.purpose : 'sign_in';
  // The tag's own label (data-page): an invalid one is said once, without its value.
  const scriptLabel = validLabel(options.page);
  const pathAllowed = options.pagePath !== false;
  const slots = new Map<string, Slot>();
  /** The most recently used slot of each purpose: the only one refreshed. */
  const newest = new Map<DeviceRiskPurpose, Slot>();
  /** When a new slot's identification last started, per purpose. */
  const lastNew = new Map<DeviceRiskPurpose, number>();
  /** What Touchque said of the workspace's page tracking: label_only and off only ever get stricter. */
  let mode: DeviceRiskPageMode | null = null;
  let tick = 0;
  const roots = new Set<ParentNode>([doc]);
  let stopped = false;
  let pointer: PointerSummaryProbe | null = null;
  try {
    pointer = deps.pointer !== undefined ? deps.pointer : options.pointer === false ? null : startPointerSummary(doc);
  } catch { /* no pointer summary: the requestId alone */ }
  // The input summary rides after the pointer summary only: without one, none.
  let input: InputSummaryProbe | null = null;
  try {
    input = !pointer ? null : deps.input !== undefined ? deps.input : startInputSummary(doc);
  } catch { /* no input summary */ }
  const valueOf = (id: DeviceRiskIdentification | null | undefined): string | null => {
    const requestId = id?.requestId;
    if (!requestId) return null;
    let out = requestId;
    try { if (pointer) out = `${requestId}.${pointer.encode()}`; } catch { return requestId; }
    try { if (pointer && input) out = `${out}.${input.encode()}`; } catch { /* the pointer summary alone */ }
    return out;
  };

  // ── page keys ──────────────────────────────────────────────────────────────
  /** The cleaned path now, unless paths are off (the integrator, or the workspace's page mode). */
  const pathKey = (): string => {
    if (!pathAllowed || mode === 'label_only' || mode === 'off') return '';
    let p: string | null = null;
    try { p = cleanPagePath(win.location.pathname); } catch { /* no path */ }
    return p === null ? '' : `p:${p}`;
  };
  /** A form's label, else an explicit one, else the tag's data-page, else the path (contract precedence). */
  const keyFor = (formLabel: unknown, explicit: unknown): string => {
    if (mode === 'off') return '';
    const label = validLabel(formLabel) ?? validLabel(explicit) ?? scriptLabel;
    return label !== null ? `l:${label}` : pathKey();
  };
  const pageKeyOf = (form: HTMLFormElement): string => keyFor(form.getAttribute(FORM_PAGE_ATTRIBUTE) || null, null);
  /** A key made before Touchque said the mode, as it is now. */
  const keyUnderMode = (pageKey: string): string => (mode === 'off' || (mode === 'label_only' && pageKey.startsWith('p:')) ? '' : pageKey);

  // ── slots ──────────────────────────────────────────────────────────────────
  const ofPurpose = (purpose: DeviceRiskPurpose) => [...slots.values()].filter((s) => s.purpose === purpose);
  /** The newest identification of a purpose, of any page (the fallback value). */
  const newestValue = (purpose: DeviceRiskPurpose): DeviceRiskIdentification | null => {
    let best: Slot | null = null;
    for (const s of slots.values()) if (s.purpose === purpose && s.current && (!best || s.at > best.at)) best = s;
    return best?.current ?? null;
  };
  /** Stops its timer; a refresh it still owes (stale) is kept for when it is the newest again. */
  const stopTimer = (s: Slot) => {
    if (s.timer) clearTimeout(s.timer);
    s.timer = null;
  };
  const drop = (s: Slot) => {
    if (slots.get(s.id) === s) slots.delete(s.id);
    stopTimer(s);
    if (newest.get(s.purpose) === s) newest.delete(s.purpose);
  };
  const canStartNew = (purpose: DeviceRiskPurpose) => {
    const last = lastNew.get(purpose);
    return last === undefined || now() - last >= NEW_PAGE_EVERY_MS;
  };
  /** A line with no value and nothing on its way: try again (a failed one at most once per 5 seconds). */
  const wantsRetry = (s: Slot) => !s.current && !s.pending && (s.failedAt === null || now() - s.failedAt >= NEW_PAGE_EVERY_MS);

  const schedule = (s: Slot, delay = REFRESH_AFTER_MS) => {
    stopTimer(s);
    s.timer = setTimeout(() => {
      s.timer = null;
      if (stopped || slots.get(s.id) !== s || newest.get(s.purpose) !== s) return;
      // A hidden tab waits: no identifications for a tab nobody looks at.
      if (doc.visibilityState === 'hidden') s.stale = true;
      else void identifyFor(s);
    }, Math.max(0, delay));
  };

  /** `s` is now the newest of its purpose: it alone keeps the refresh timer. */
  const use = (s: Slot) => {
    tick += 1;
    s.used = tick;
    const before = newest.get(s.purpose);
    if (before === s) return;
    if (before) stopTimer(before);
    newest.set(s.purpose, s);
    // A refresh it owes (a hidden tab, another route) goes now.
    if (s.stale && !s.pending) void identifyFor(s);
    // Its own 10 minutes again, for what is left of them.
    else if (s.current && !s.pending) {
      const left = REFRESH_AFTER_MS - (now() - s.at);
      if (left <= 0) void identifyFor(s);
      else schedule(s, left);
    }
  };

  /**
   * A new slot (the caller checked the limits); the least recently used of the purpose goes past 4. The page's
   * first line does not count toward the 5 seconds (`counts` false): a labelled form may start its own at once.
   */
  const create = (purpose: DeviceRiskPurpose, pageKey: string, counts = true): Slot => {
    const same = ofPurpose(purpose);
    if (same.length >= MAX_PAGE_SLOTS) drop(same.reduce((a, b) => (a.used <= b.used ? a : b)));
    const s: Slot = { purpose, pageKey, id: slotId(purpose, pageKey), current: null, at: 0, pending: null, timer: null, stale: false, failedAt: null, used: 0 };
    slots.set(s.id, s);
    if (counts) lastNew.set(purpose, now());
    use(s);
    return s;
  };

  /** Touchque said label_only or off: slots keyed by a path (or, under off, by anything) fold into "". */
  const learn = (pageMode: DeviceRiskPageMode | null | undefined) => {
    const stricter = (pageMode === 'off' && mode !== 'off') || (pageMode === 'label_only' && mode === null);
    if (!stricter) return;
    mode = pageMode as DeviceRiskPageMode;
    for (const s of [...slots.values()]) {
      const pageKey = keyUnderMode(s.pageKey);
      if (pageKey === s.pageKey) continue;
      const wasNewest = newest.get(s.purpose) === s;
      slots.delete(s.id);
      const there = slots.get(slotId(s.purpose, pageKey));
      if (there) {
        // Two lines become one: the one with the newer value stays.
        if (!s.current || (there.current && there.at > s.at)) { drop(s); if (wasNewest) use(there); continue; }
        if (newest.get(there.purpose) === there) newest.set(s.purpose, s);
        drop(there);
      }
      s.pageKey = pageKey;
      s.id = slotId(s.purpose, pageKey);
      slots.set(s.id, s);
    }
  };

  // ── forms ──────────────────────────────────────────────────────────────────
  const purposeOf = (form: HTMLFormElement): DeviceRiskPurpose => {
    const own = form.getAttribute(FORM_PURPOSE_ATTRIBUTE);
    return isPurpose(own) ? own : pagePurpose;
  };
  const formsIn = (root: ParentNode): HTMLFormElement[] => {
    const out: HTMLFormElement[] = [];
    if ((root as Element).tagName === 'FORM') out.push(root as HTMLFormElement);
    if (typeof (root as Element).querySelectorAll === 'function') out.push(...Array.from((root as Element).querySelectorAll('form')));
    return out;
  };
  const fieldOf = (form: HTMLFormElement): HTMLInputElement => {
    const existing = Array.from(form.querySelectorAll('input')).find((i) => i.name === REQUEST_ID_FIELD);
    if (existing) return existing;
    const field = doc.createElement('input');
    field.type = 'hidden';
    field.name = REQUEST_ID_FIELD;
    form.appendChild(field);
    return field;
  };
  /** The form's own line now (its page key recomputed: a single-page app may have moved on). */
  const lineOf = (form: HTMLFormElement) => {
    const purpose = purposeOf(form);
    const pageKey = pageKeyOf(form);
    return { purpose, pageKey, slot: slots.get(slotId(purpose, pageKey)) ?? null };
  };
  /** Its own page's requestId, else the newest of its purpose (never empty when one exists). */
  const fillForm = (form: HTMLFormElement) => {
    const { purpose, slot: s } = lineOf(form);
    fieldOf(form).value = (s?.current ?? newestValue(purpose))?.requestId ?? '';
    return s;
  };
  const fillAll = () => {
    for (const root of roots) for (const form of formsIn(root)) fillForm(form);
  };
  const formOf = (target: EventTarget | null): HTMLFormElement | null => {
    const el = target as (Element & { form?: HTMLFormElement | null }) | null;
    if (!el || typeof el !== 'object') return null;
    if (el.tagName === 'FORM') return el as HTMLFormElement;
    if (el.form && el.form.tagName === 'FORM') return el.form;
    try { return (el.closest?.('form') as HTMLFormElement | null) ?? null; } catch { return null; }
  };

  const identifyFor = (s: Slot): Promise<DeviceRiskIdentification | null> => {
    if (s.pending) return s.pending;
    if (stopped) return Promise.resolve(s.current);
    // A path line is identified on its own path only: a single-page app that moved on (a timer firing on
    // the next route) would give it another page. It waits, owed, until its form is used on that path again.
    if (s.pageKey.startsWith('p:') && pathKey() !== s.pageKey) {
      s.stale = true;
      return Promise.resolve(s.current);
    }
    s.stale = false;
    // A label goes as the page; "" sends none; a path key lets identify() read location.pathname itself, at call time.
    const page: Partial<DeviceRiskIdentifyOptions> = s.pageKey.startsWith('l:') ? { page: s.pageKey.slice(2), pagePath: false }
      : s.pageKey === '' ? { pagePath: false } : {};
    s.pending = risk.identify({ siteKey: options.siteKey, purpose: s.purpose, apiBaseUrl: options.apiBaseUrl, pageView: true, ...page })
      .catch((err: unknown) => {
        // A wrong site key or API address: said once, the page goes on.
        logWarn(`Touchque device.js: ${errorText(err)}`);
        return null;
      })
      .then((id) => {
        s.pending = null;
        if (stopped || slots.get(s.id) !== s) return id; // stopped, or the slot went (past 4 pages)
        s.current = id;
        s.at = now();
        s.failedAt = id ? null : s.at;
        learn(id?.pageMode);
        if (slots.get(s.id) !== s) return id;
        fillAll();
        if (id && newest.get(s.purpose) === s) schedule(s);
        try {
          doc.dispatchEvent(new CustomEvent(DEVICE_EVENT, {
            detail: {
              purpose: s.purpose,
              requestId: id?.requestId ?? null,
              visitorId: id?.visitorId ?? null,
              confidence: id?.confidence ?? null,
              page: id?.page ?? null,
              pageSource: (id?.pageSource ?? null) as DeviceRiskPageSource | null,
            },
          }));
        } catch { /* no CustomEvent: nothing to tell */ }
        return id;
      });
    return s.pending;
  };

  const scan = (root: ParentNode) => {
    for (const form of formsIn(root)) {
      const { purpose, pageKey, slot: s } = lineOf(form);
      fieldOf(form).value = (s?.current ?? newestValue(purpose))?.requestId ?? '';
      // A scan alone starts only a purpose's first line (as before 3.3.0); a new page waits for its form's focus or submit.
      // The page's own purpose waits for its load line (which may still wait for the parser).
      if (!s && !ofPurpose(purpose).length && (purpose !== pagePurpose || loadStarted) && canStartNew(purpose)) {
        void identifyFor(create(purpose, pageKey));
      } else if (s && s.failedAt !== null && wantsRetry(s)) {
        // Its identification failed: a form added later tries again (as 3.2.0 did).
        void identifyFor(s);
      }
    }
  };

  /** The newest line of each purpose, when its 10 minutes are up or it waited in a hidden tab. */
  const freshen = () => {
    for (const s of newest.values()) {
      if (s.stale || (s.at && now() - s.at >= REFRESH_AFTER_MS)) void identifyFor(s);
    }
  };
  const onFocus = (e: Event) => {
    try {
      const form = formOf(e.target);
      if (form) {
        const { purpose, pageKey, slot: s } = lineOf(form);
        if (s) {
          use(s);
          // No value yet (it failed, or a submit made it and its timer gave way): this form's line now.
          if (wantsRetry(s)) void identifyFor(s);
        } else if (canStartNew(purpose)) void identifyFor(create(purpose, pageKey));
      }
    } catch { /* the page goes on */ }
    freshen();
  };
  const onVisible = () => {
    if (doc.visibilityState === 'hidden') return;
    try { fillAll(); } catch { /* ignore */ }
    freshen();
  };
  const onSubmit = (e: Event) => {
    const form = e.target as HTMLFormElement | null;
    if (!form || form.tagName !== 'FORM') return;
    const { purpose, pageKey, slot: s } = lineOf(form);
    // Before the browser reads the form (this listener runs first, on capture): its own page's value, else the
    // newest of its purpose.
    const value = valueOf(s?.current ?? newestValue(purpose));
    if (value) fieldOf(form).value = value;
    // No press, tap or key from the person since the page loaded: a script sent this form (3.2.0).
    try { if (!trustedInputSeen(win)) addPageMark(win, 'scripted_click'); } catch { /* ignore */ }
    // What the page found since the identification goes now, before the page may go away.
    try { risk.flush?.(); } catch { /* ignore */ }
    // The submitted form already holds its value; the next attempt gets a new one (its own page's line).
    let next: Slot | null = s;
    if (next) use(next);
    else if (canStartNew(purpose)) next = create(purpose, pageKey);
    if (!next) return;
    const line = next;
    const sentAt = now();
    setTimeout(() => {
      // Not twice: a focus may already have given it a new value since the submit.
      if (!stopped && slots.get(line.id) === line && newest.get(line.purpose) === line && !(line.at > sentAt)) void identifyFor(line);
    }, AFTER_SUBMIT_MS);
  };
  const Observer = (win as Window & { MutationObserver?: typeof MutationObserver }).MutationObserver;
  const observer = typeof Observer === 'function'
    ? new Observer((records: MutationRecord[]) => {
      for (const r of records) for (const node of Array.from(r.addedNodes)) if (node.nodeType === 1) scan(node as Element);
    })
    : null;

  /** The page's own line for a purpose (no form): an explicit label, the tag's data-page or the path. */
  const pageLine = (purpose: DeviceRiskPurpose, explicit?: unknown) => slots.get(slotId(purpose, keyFor(null, explicit))) ?? null;
  const currentOf = (purpose: DeviceRiskPurpose, explicit?: unknown) => pageLine(purpose, explicit)?.current ?? newestValue(purpose);

  /**
   * The first line's key: the label every form of the page's purpose shares (a form's label is the highest
   * level), else the page's own key (the tag's data-page or the path).
   */
  const loadKey = (): string => {
    let shared: string | null | undefined;
    try {
      for (const root of roots) {
        for (const form of formsIn(root)) {
          if (purposeOf(form) !== pagePurpose) continue;
          const own = validLabel(form.getAttribute(FORM_PAGE_ATTRIBUTE) || null);
          if (own === null || (shared !== undefined && own !== shared)) return keyFor(null, null);
          shared = own;
        }
      }
    } catch { /* no forms to read */ }
    return keyFor(shared ?? null, null);
  };
  let loadStarted = false;
  const startLoad = (): Promise<DeviceRiskIdentification | null> => {
    loadStarted = true;
    const pageKey = loadKey();
    return identifyFor(slots.get(slotId(pagePurpose, pageKey)) ?? create(pagePurpose, pageKey, false));
  };
  // An async tag can run before the parser reached the forms: the first identification waits for them, so a
  // labelled page's first identification carries its label (and no path line is made for it).
  let waitsForForms = false;
  try { waitsForForms = doc.readyState === 'loading' && typeof doc.addEventListener === 'function'; } catch { /* start now */ }
  const ready: Promise<DeviceRiskIdentification | null> = waitsForForms
    ? new Promise((resolve) => {
      doc.addEventListener('DOMContentLoaded', () => resolve(startLoad()), { once: true });
    })
    : startLoad();
  try {
    observer?.observe(doc.documentElement, { childList: true, subtree: true });
    doc.addEventListener('submit', onSubmit, true);
    doc.addEventListener('visibilitychange', onVisible);
    doc.addEventListener('focusin', onFocus);
    scan(doc);
    // An async tag can run before the parser reached the forms (the load line starts first, above).
    if (waitsForForms) doc.addEventListener('DOMContentLoaded', () => scan(doc), { once: true });
  } catch { /* a page without a DOM to watch: ready still answers */ }

  return {
    ready,
    get requestId() { return currentOf(pagePurpose)?.requestId ?? null; },
    get visitorId() { return currentOf(pagePurpose)?.visitorId ?? null; },
    get page() {
      const id = currentOf(pagePurpose);
      if (id) return id.page ?? null;
      const pageKey = keyFor(null, null);
      return pageKey === '' ? null : pageKey.slice(2);
    },
    value: (purpose, page) => valueOf(currentOf(isPurpose(purpose) ? purpose : pagePurpose, page)),
    refresh: (purpose, page) => {
      const p = isPurpose(purpose) ? purpose : pagePurpose;
      const pageKey = keyFor(null, page);
      const s = slots.get(slotId(p, pageKey));
      if (s) use(s);
      // Asked for by the page's own code: a new line now, past the 5-second limit (the 4-page limit holds).
      return identifyFor(s ?? create(p, pageKey));
    },
    attach(root) { roots.add(root); scan(root); },
    stop() {
      stopped = true;
      observer?.disconnect();
      doc.removeEventListener('submit', onSubmit, true);
      doc.removeEventListener('visibilitychange', onVisible);
      doc.removeEventListener('focusin', onFocus);
      for (const s of slots.values()) stopTimer(s);
      pointer?.stop();
      input?.stop();
    },
    version: DEVICE_TAG_VERSION,
  };
}

/**
 * The tag's own start: reads data-site-key, data-purpose, data-api, data-pointer, data-page and data-page-path
 * from its script element.
 */
export function installFromScript(script: HTMLScriptElement | null, win: Window = window): TouchqueDevice {
  const w = win as Window & { TouchqueDevice?: TouchqueDevice };
  if (w.TouchqueDevice) return w.TouchqueDevice; // the tag twice on one page
  const el = script ?? win.document.querySelector<HTMLScriptElement>('script[data-site-key]');
  const siteKey = el?.getAttribute('data-site-key') || '';
  const purpose = el?.getAttribute('data-purpose') || undefined;
  const apiBaseUrl = el?.getAttribute('data-api') || undefined;
  const pointer = el?.getAttribute('data-pointer') !== 'off';
  const page = el?.getAttribute(PAGE_ATTRIBUTE) || undefined;
  const pagePath = el?.getAttribute(PAGE_PATH_ATTRIBUTE) !== 'off';
  if (el?.hasAttribute('data-debug') && typeof console !== 'undefined') setTouchqueLogger(console);
  const device = siteKey
    ? installDeviceRiskTag({ siteKey, purpose: purpose as DeviceRiskPurpose | undefined, apiBaseUrl, pointer, page, pagePath }, { win })
    : unconfigured();
  w.TouchqueDevice = device;
  return device;
}

function unconfigured(): TouchqueDevice {
  logWarn('Touchque device.js: data-site-key is missing on the script tag (dashboard → Device risk → Settings).');
  return {
    ready: Promise.resolve(null),
    requestId: null,
    visitorId: null,
    page: null,
    value: () => null,
    refresh: () => Promise.resolve(null),
    attach: () => {},
    stop: () => {},
    version: DEVICE_TAG_VERSION,
  };
}
