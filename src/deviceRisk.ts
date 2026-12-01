// src/deviceRisk.ts
// Device risk: a visitor ID for the browser on your sign-in, sign-up,
// password-reset or approval page, and does anything about it look wrong?
//
//   import { deviceRisk } from '@touchque/web';
//   const { visitorId, requestId, confidence } = await deviceRisk.identify({ siteKey, purpose: 'sign_up' });
//   hidden.value = requestId;   // your server reads the trusted result by requestId
//
// identify() sends the page's report to Touchque with your workspace's public
// site key (dashboard → Device risk → Settings) and gets back a visitorId of
// your workspace (another Touchque customer sees another one for the same
// browser), the requestId of this identification and how sure Touchque is.
// Never trust them on the page: your server reads the signals and the risk
// engine's verdict by requestId (deviceRisk.getEvent / deviceRisk.check) or
// passes the requestId to login.request and risk.check. Every signal only
// ever asks for more; nothing blocks on its own.
//
// collect() is the relay alternative: the encoded report for your server to
// pass as `deviceRisk` (no call from the page to Touchque).
//
// What is sent: coarse traits (OS, browser family and major version, time
// zone, languages, screen size, cores, memory, touch points, the graphics
// card's name) and short hashes of how this browser draws text, plays a test
// sound and which of 25 common fonts it has; plus findings (patched browser
// functions, a virtual or software graphics card, a headless browser, a
// private window where the browser lets that be seen). Touchque keeps none of
// the raw values: it stores keyed hashes (a separate key per workspace, so no
// browser is ever linked across Touchque customers) and coarse labels, for the
// 30 to 90 days the workspace sets.
//
// Use it only on sign-in, sign-up, password-reset and approval pages, and
// name it in your privacy notice. In the EU, storage and device reading for
// anything beyond the security of a sign-in the user asked for needs consent
// (ePrivacy 5(3)); under KVKK, security is a legitimate interest.
//
// The report is sealed with this browser's device-bound key (the same
// non-extractable key as silent sign-ins) where the browser has one: Touchque
// sees it came whole from a browser holding that key, from this page's
// origin, once. A seal does not make the traits true: anything on the page
// can lie to its own report, which is why Touchque checks them against each
// other, against what it sees on the network, and against visitors it knew.

import { audioSignature, canvasSignature, digestHex, installedFonts, readOrCreateDeviceId, webglRenderer } from './fingerprint';
import { browserKey as defaultBrowserKey } from './browserKey';
import type { BrowserKey, DeviceSeal } from './browserKey';
import { logWarn, errorText } from './log';
import { sealReport } from './envelope';
import { browserFamily, osFamily, CHROMIUM_FAMILIES } from './browserFamily';
import { AGENT_CODES, onPageMarks, pageMarks, startAgentMarks } from './agentMarks';
import { pageModeOf, resolvePage, validLabel } from './pagePath';
import type { DeviceRiskPageMode, DeviceRiskPageSource } from './pagePath';

export { browserFamily, osFamily };

/** The page the report is collected on. Device risk is for these pages only. */
export type DeviceRiskPurpose = 'sign_in' | 'sign_up' | 'password_reset' | 'approval';
export const DEVICE_RISK_PURPOSES: readonly DeviceRiskPurpose[] = ['sign_in', 'sign_up', 'password_reset', 'approval'];

/** The form field a report travels in from the browser to your server. */
export const DEVICE_RISK_FIELD = 'deviceRisk';
/**
 * The header guarded requests carry the page's Device risk identification in
 * (`@touchque/web`'s `touchqueFetch` sends the tag's `TouchqueDevice.value()`).
 * The server SDK one-liners read it after the `touchque_request_id` field.
 */
export const DEVICE_RISK_HEADER = 'X-Touchque-Device';

/** Coarse traits. Raw here, never stored raw: the server keeps keyed hashes and coarse labels. */
export interface DeviceRiskTraits {
  /** OS family: Windows, macOS, Linux, Android, iOS, ChromeOS or Other. */
  os: string;
  /** Browser family: Chrome, Edge, Firefox, Safari, Opera, Samsung or Other. */
  br: string;
  /** Browser major version (0 when unknown). Left out of matching: an update is the same device. */
  bv: number;
  /** navigator.platform, at most 32 characters. */
  pf: string;
  /** IANA time zone, e.g. Europe/Istanbul. */
  tz: string;
  /** Minutes west of UTC now (Date.getTimezoneOffset). */
  tzo: number;
  /** navigator.languages, at most 3, each at most 16 characters. */
  lang: string[];
  /** Screen size as long x short side (rotation does not change it). */
  scr: string;
  cd: number;
  /** devicePixelRatio, 2 decimals. */
  dpr: number;
  /** hardwareConcurrency. */
  hc: number;
  /** deviceMemory (Chromium), else null. */
  dm: number | null;
  /** maxTouchPoints. */
  tp: number;
  /** WebGL unmasked vendor|renderer, at most 128 characters, or null. */
  gpu: string | null;
  /** 16-hex digests (null when not available): canvas text drawing, the audio test, the probe fonts found, Math results, WebGL limits. */
  cv: string | null;
  au: string | null;
  fn: string | null;
  mt: string | null;
  wg: string | null;
}

/** What the page found about itself. Names only: stable codes the server and the dashboard explain. */
export interface DeviceRiskFindings {
  /** Browser functions replaced by script, and traits that contradict each other. */
  tamper: string[];
  /** A virtual machine, software graphics, a headless or automated browser. */
  vm: string[];
  /**
   * Which automation tool left its marks on the page (selenium, playwright, puppeteer, phantomjs, nightmare,
   * headless_chrome) and cdp: the DevTools protocol is attached (a driver, an AI agent, or developer tools open).
   * Since 2.3.0. Since 3.2.0 also the AI agent driving the page (claude_agent, comet_agent, genspark_agent,
   * browser_use, stagehand, skyvern) and input only software sends: cdp_input (a mouse press with no pressure),
   * input_no_focus (a press or key into a page that is not focused), insert_text_bulk (text with no key pressed),
   * scripted_click (a form sent with no press or key at all). Sorted.
   */
  auto: string[];
  /** How a private window showed itself (chromium_quota, firefox_no_sw, safari_opfs), or null. */
  priv: string | null;
  /** Brave (randomises some traits on purpose: not suspicious, but the server trusts those traits less). */
  brave: boolean;
  /** Two drawings of the same canvas differed: noise added by an extension or an anti-detect browser. */
  cvNoise: boolean;
  /** Which storage the page could use. */
  storage: { ls: boolean; idb: boolean; cookie: boolean };
}

/** The signed part of a report. */
export interface DeviceRiskBody {
  v: 1;
  p: DeviceRiskPurpose;
  /** The page's origin. */
  aud: string;
  /**
   * The page (3.3.0): a label (`checkout-login`) or the cleaned path (`/checkout/login`). Right after `aud`,
   * inside the sealed text. Both `pg` and `pgs` or neither (never null or empty).
   */
  pg?: string;
  /** Where `pg` came from (3.3.0). */
  pgs?: DeviceRiskPageSource;
  /** Unix seconds. */
  iat: number;
  /** base64url of 16 random bytes; the server accepts each once. */
  nonce: string;
  /** This browser's stored random id (`tq2_…`, shared with collectDeviceSignals), or null. */
  sid: string | null;
  /** Touchque's fresh value the page asked for just before (3.1.0), when it got one. */
  ch?: string;
  /** The tag's version (3.1.0). */
  tv?: string;
  t: DeviceRiskTraits;
  s: DeviceRiskFindings;
  /** Milliseconds the collection took. */
  ms: number;
}

/** What `collect` encodes: `body` is the exact JSON text the seal covers. */
export interface DeviceRiskReport {
  v: 1;
  body: string;
  seal?: DeviceSeal;
}

export interface DeviceRiskCollectOptions {
  purpose: DeviceRiskPurpose;
  /**
   * The key that seals the report. Default: the shared `browserKey`. `null`
   * sends it unsealed (the server trusts it less).
   */
  browserKey?: BrowserKey | null;
  /** Give up on the slow parts (audio, private-window check) after this long. Default 1500 ms. */
  timeoutMs?: number;
  /** Encrypt the report for Touchque (default). `false` sends the plain report (tests, debugging). */
  encrypt?: boolean;
  /** Touchque's fresh value for this report (`identify` asks for it first; 3.1.0). */
  challenge?: string | null;
  /** A page label (`checkout-login`): wins over the automatic path. Invalid: ignored with a console warning that does not repeat the value. */
  page?: string;
  /**
   * Send the automatic cleaned path when no label is given. identify(): default true, sent only when the
   * workspace's page mode is `path`. collect(): sent only when this is `true` (collect cannot ask Touchque for
   * the mode; the server drops it under label_only/off).
   */
  pagePath?: boolean;
}

export interface DeviceRiskIdentifyOptions extends DeviceRiskCollectOptions {
  /** Your workspace's public site key (`tqpk_…`, dashboard → Device risk → Settings). */
  siteKey: string;
  /** Touchque's API, default `https://api.touchque.com`. */
  apiBaseUrl?: string;
  /** Injectable fetch. Default: the global `fetch`. */
  fetch?: typeof fetch;
  /**
   * Identified when the page loads, not when the form is sent (the script
   * tag does this): Touchque counts it (a sign-up, a country) when your
   * server checks it, not per page view.
   */
  pageView?: boolean;
}

/** What the page gets. Never trust it alone: your server reads the identification by `requestId`. */
export interface DeviceRiskIdentification {
  /** This browser in your workspace only (`tqv_…`). */
  visitorId: string;
  /** This identification (`dre_…`): send it to your server. Usable for one account, for 15 minutes. */
  requestId: string;
  /** 0.99 sealed by the device key, 0.95 its stored id, up to 0.9 a match of its traits, 0.5 to 0.6 a first sight. */
  confidence: number;
  /** What the report carried (null: no page). Since 3.3.0. */
  page: string | null;
  pageSource: DeviceRiskPageSource | null;
  /** The workspace's page mode from Touchque's answer, null when Touchque did not say (older server, timeout). */
  pageMode: DeviceRiskPageMode | null;
}

/** The page a report carries (both null: none). */
interface ReportPage { pg: string | null; pgs: DeviceRiskPageSource | null }
const NO_PAGE: ReportPage = { pg: null, pgs: null };

export interface DeviceRisk {
  /**
   * Identifies this browser with Touchque (your site key, from your own
   * origin): `{ visitorId, requestId, confidence }`, or `null` (never throws)
   * when Touchque could not be reached or refused (the reason is logged to
   * the console). Send `requestId` to your server.
   *
   * Since 3.2.0 the identification keeps learning for 15 minutes: an AI agent
   * reads a page before it acts, so its marks, clicks and typing come later.
   * When the page sees one (agentMarks.ts), identify's page adds it to the
   * identification (`POST /device-risk/identify { siteKey, requestId, late }`,
   * codes only, at most 5 times), and your server's check weighs it.
   */
  identify(options: DeviceRiskIdentifyOptions): Promise<DeviceRiskIdentification | null>;
  /**
   * Sends what the page found since its identifications (late evidence) now,
   * in a request that outlives the page, after checking for automation once
   * more: the script tag calls it when a form is sent. Never throws.
   */
  flush(): void;
  /**
   * The encoded report (base64url JSON) for your server to pass to Touchque
   * as `deviceRisk` (the relay alternative to identify). Never throws; collects what it can.
   */
  collect(options: DeviceRiskCollectOptions): Promise<string>;
  /** The report before encoding, for tests and debugging. */
  report(options: DeviceRiskCollectOptions): Promise<DeviceRiskReport>;
}

const MAX_ENCODED = 6144;

function base64url(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.length; i += 1) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function encodeJson(value: unknown): string {
  return base64url(new TextEncoder().encode(JSON.stringify(value)));
}

function randomNonce(): string {
  const bytes = new Uint8Array(16);
  try { crypto.getRandomValues(bytes); } catch { for (let i = 0; i < 16; i += 1) bytes[i] = Math.floor(Math.random() * 256); }
  return base64url(bytes);
}

const short = (v: unknown, n: number) => (typeof v === 'string' ? v.slice(0, n) : '');
const hex16 = async (input: string | null) => (input === null ? null : (await digestHex(input)).hex.slice(0, 16));

function within<T>(work: Promise<T>, ms: number, fallback: T): Promise<T> {
  return new Promise((resolve) => {
    const timer = setTimeout(() => resolve(fallback), ms);
    work.then((v) => { clearTimeout(timer); resolve(v); }, () => { clearTimeout(timer); resolve(fallback); });
  });
}

// ── traits ──────────────────────────────────────────────────────────────────

function mathDigestInput(): string {
  // Engines differ in the last bits of these (V8, SpiderMonkey, JavaScriptCore, and per CPU).
  const M = Math;
  return [M.acos(0.123124234234234242), M.acosh(1e308), M.asinh(1), M.atanh(0.5), M.expm1(1), M.sinh(1),
    M.cosh(1), M.tan(-1e300), M.log1p(10), M.cbrt(Math.PI), M.exp(1) ** 10].map(String).join(',');
}

function webglLimits(): string | null {
  try {
    const gl = document.createElement('canvas').getContext('webgl') as WebGLRenderingContext | null;
    if (!gl) return null;
    const keys = [gl.MAX_TEXTURE_SIZE, gl.MAX_RENDERBUFFER_SIZE, gl.MAX_VERTEX_ATTRIBS, gl.MAX_VERTEX_UNIFORM_VECTORS,
      gl.MAX_FRAGMENT_UNIFORM_VECTORS, gl.MAX_VARYING_VECTORS, gl.MAX_COMBINED_TEXTURE_IMAGE_UNITS, gl.MAX_VIEWPORT_DIMS,
      gl.ALIASED_LINE_WIDTH_RANGE, gl.ALIASED_POINT_SIZE_RANGE];
    const values = keys.map((k) => { const v = gl.getParameter(k); return v && typeof v === 'object' ? Array.from(v as ArrayLike<number>).join('x') : String(v); });
    const ext = (gl.getSupportedExtensions() || []).slice().sort().join(',');
    return `${values.join('|')}#${ext}`;
  } catch {
    return null;
  }
}

async function collectTraits(win: Window): Promise<{ traits: DeviceRiskTraits; canvasRaw: string | null; gpuRaw: string | null; fonts: string[] | null }> {
  const nav = win.navigator as Navigator & { deviceMemory?: number };
  const ua = nav.userAgent || '';
  const platform = short(nav.platform, 32);
  const { br, bv } = browserFamily(ua);
  let tz = '';
  try { tz = Intl.DateTimeFormat().resolvedOptions().timeZone || ''; } catch { /* ignore */ }
  const w = win.screen?.width || 0;
  const h = win.screen?.height || 0;
  const canvasRaw = canvasSignature();
  const gpuRaw = webglRenderer();
  const fonts = installedFonts();
  const traits: DeviceRiskTraits = {
    os: osFamily(ua, platform),
    br,
    bv,
    pf: platform,
    tz: short(tz, 64),
    tzo: new Date().getTimezoneOffset(),
    lang: (Array.isArray(nav.languages) && nav.languages.length ? nav.languages : [nav.language || '']).slice(0, 3).map((l) => short(l, 16)),
    scr: `${Math.max(w, h)}x${Math.min(w, h)}`,
    cd: win.screen?.colorDepth || 0,
    dpr: Math.round((win.devicePixelRatio || 1) * 100) / 100,
    hc: nav.hardwareConcurrency || 0,
    dm: typeof nav.deviceMemory === 'number' ? nav.deviceMemory : null,
    tp: nav.maxTouchPoints || 0,
    gpu: gpuRaw ? gpuRaw.slice(0, 128) : null,
    cv: await hex16(canvasRaw),
    au: null,
    fn: fonts ? await hex16(fonts.join(',')) : null,
    mt: await hex16(mathDigestInput()),
    wg: await hex16(webglLimits()),
  };
  return { traits, canvasRaw, gpuRaw, fonts };
}

// ── findings ────────────────────────────────────────────────────────────────

const NATIVE = /\{\s*\[native code\]\s*\}\s*$/;

/** The getters and methods anti-detect tools and spoofing extensions replace. */
const WATCHED: Array<[string, () => object | undefined, string, 'get' | 'value']> = [
  ['nav_user_agent', () => Navigator.prototype, 'userAgent', 'get'],
  ['nav_platform', () => Navigator.prototype, 'platform', 'get'],
  ['nav_languages', () => Navigator.prototype, 'languages', 'get'],
  ['nav_cores', () => Navigator.prototype, 'hardwareConcurrency', 'get'],
  ['nav_webdriver', () => Navigator.prototype, 'webdriver', 'get'],
  ['nav_touch', () => Navigator.prototype, 'maxTouchPoints', 'get'],
  ['screen_width', () => Screen.prototype, 'width', 'get'],
  ['screen_height', () => Screen.prototype, 'height', 'get'],
  ['canvas_data_url', () => HTMLCanvasElement.prototype, 'toDataURL', 'value'],
  ['canvas_context', () => HTMLCanvasElement.prototype, 'getContext', 'value'],
  ['canvas_image_data', () => (typeof CanvasRenderingContext2D !== 'undefined' ? CanvasRenderingContext2D.prototype : undefined), 'getImageData', 'value'],
  ['webgl_parameter', () => (typeof WebGLRenderingContext !== 'undefined' ? WebGLRenderingContext.prototype : undefined), 'getParameter', 'value'],
  ['tz_resolved', () => Intl.DateTimeFormat.prototype, 'resolvedOptions', 'value'],
  ['tz_offset', () => Date.prototype, 'getTimezoneOffset', 'value'],
  ['audio_channel', () => (typeof AudioBuffer !== 'undefined' ? AudioBuffer.prototype : undefined), 'getChannelData', 'value'],
];

/** Instance properties that only exist when script defined them over the prototype's getter. */
const OWN_ON_INSTANCE: Array<[string, () => object | undefined, string]> = [
  ['nav_own_property', () => navigator, 'userAgent'],
  ['nav_own_property', () => navigator, 'platform'],
  ['nav_own_property', () => navigator, 'webdriver'],
  ['nav_own_property', () => navigator, 'hardwareConcurrency'],
  ['nav_own_property', () => navigator, 'languages'],
  ['screen_own_property', () => screen, 'width'],
];

function isNative(fn: unknown): boolean {
  try {
    if (typeof fn !== 'function') return true; // nothing to judge
    if (!NATIVE.test(Function.prototype.toString.call(fn))) return false;
    // Native methods and getters have no own prototype; a `function () {}` stand-in does.
    return !Object.prototype.hasOwnProperty.call(fn, 'prototype');
  } catch {
    return false; // a Proxy whose toString trap throws
  }
}

/** `native` decides what counts as the browser's own code (tests pass their own: jsdom is written in JavaScript). */
export function tamperFindings(win: Window, native: (fn: unknown) => boolean = isNative): string[] {
  const out = new Set<string>();
  if (!native(Function.prototype.toString)) out.add('fn_to_string');
  for (const [code, target, prop, kind] of WATCHED) {
    try {
      const proto = target();
      if (!proto) continue;
      const d = Object.getOwnPropertyDescriptor(proto, prop);
      if (!d) continue;
      if (!native(kind === 'get' ? d.get : d.value)) out.add(code);
    } catch { /* a throwing getter is not evidence by itself */ }
  }
  for (const [code, target, prop] of OWN_ON_INSTANCE) {
    try {
      const obj = target();
      if (obj && Object.prototype.hasOwnProperty.call(obj, prop)) out.add(code);
    } catch { /* ignore */ }
  }
  const nav = win.navigator as Navigator & { userAgentData?: { platform?: string; brands?: Array<{ brand: string }> } };
  const ua = nav.userAgent || '';
  const os = osFamily(ua, '');
  const pf = nav.platform || '';
  // What the User-Agent says against what the rest of the browser says.
  try {
    const pfOs = /^Win/.test(pf) ? 'Windows' : /^Mac/.test(pf) ? 'macOS' : /^(iPhone|iPad|iPod)/.test(pf) ? 'iOS' : /Linux|Android/.test(pf) ? 'Linux' : '';
    const uaOs = os === 'Android' || os === 'ChromeOS' ? 'Linux' : os;
    // iPadOS asks for desktop pages as a Mac with touch points: the same device.
    if (pfOs && uaOs !== 'Other' && pfOs !== uaOs && !(uaOs === 'iOS' && pfOs === 'macOS') && !(uaOs === 'macOS' && pfOs === 'iOS')) out.add('ua_platform_mismatch');
  } catch { /* ignore */ }
  try {
    const chPf = nav.userAgentData?.platform;
    if (chPf) {
      const map: Record<string, string> = { Windows: 'Windows', macOS: 'macOS', Linux: 'Linux', Android: 'Android', 'Chrome OS': 'ChromeOS', ChromeOS: 'ChromeOS', iOS: 'iOS' };
      if (map[chPf] && os !== 'Other' && map[chPf] !== os) out.add('uach_platform_mismatch');
    }
  } catch { /* ignore */ }
  try {
    const gecko = typeof (win as unknown as { mozInnerScreenX?: number }).mozInnerScreenX === 'number';
    const { br } = browserFamily(ua);
    if (br === 'Firefox' && !/FxiOS/.test(ua) && !gecko) out.add('ua_engine_mismatch');
    if ((br === 'Chrome' || br === 'Edge' || br === 'Opera') && !/CriOS|EdgiOS|OPT\//.test(ua) && gecko) out.add('ua_engine_mismatch');
  } catch { /* ignore */ }
  try {
    const langs = nav.languages;
    if (Array.isArray(langs) && langs.length && nav.language && langs[0] !== nav.language) out.add('language_mismatch');
  } catch { /* ignore */ }
  // The zone the browser names against the offset its clock uses (an extension that changed only one).
  try {
    const tz = Intl.DateTimeFormat().resolvedOptions().timeZone;
    if (tz) {
      const now = new Date();
      const there = new Date(now.toLocaleString('en-US', { timeZone: tz }));
      const utc = new Date(now.toLocaleString('en-US', { timeZone: 'UTC' }));
      const zoneOffset = Math.round((utc.getTime() - there.getTime()) / 60000);
      if (Math.abs(zoneOffset - now.getTimezoneOffset()) > 1) out.add('timezone_mismatch');
    }
  } catch { /* ignore */ }
  try {
    const hc = nav.hardwareConcurrency;
    if (typeof hc === 'number' && (hc < 1 || hc > 256 || !Number.isInteger(hc))) out.add('impossible_cores');
  } catch { /* ignore */ }
  return [...out].sort();
}

/** Which JavaScript engine runs the page, by the wording of one TypeError (each engine words it its own way), or null. */
export function jsEngine(): 'v8' | 'jsc' | 'gecko' | null {
  try {
    const nothing = null as unknown as { x: unknown };
    return nothing.x === undefined ? null : null;
  } catch (e) {
    const m = String((e as Error)?.message || '');
    if (/Cannot read propert/.test(m)) return 'v8';
    if (/is not an object/.test(m)) return 'jsc';
    if (/has no properties|can't access property/.test(m)) return 'gecko';
    return null;
  }
}

// Graphics only one platform has: a phone's chip on a desktop, a desktop card
// on a phone (an emulator, or a desktop tool dressed as a phone). Windows on
// Snapdragon shows Adreno, so Adreno is not a phone sign on Windows.
const DESKTOP_GPU = /NVIDIA|GeForce|Quadro|Radeon|Intel\(R\)|Intel Iris|Intel UHD|Intel HD|Direct3D|D3D11|Apple M\d|Metal Renderer/i;
const PHONE_GPU = /Mali-|PowerVR|Xclipse|Immortalis|Adreno/i;

/**
 * Traits that cannot all be true at once: what the browser says it is against
 * what its engine, graphics, fonts, touch and screen show. Anti-detect
 * browsers, emulators, desktop tools that pose as an iPhone or an Android
 * phone, and user-agent changers get these wrong even when they patch the
 * browser natively (native checks then pass). `engine` is the page's
 * (jsEngine); tests pass their own. Codes only, sorted.
 */
export function consistencyFindings(
  win: Window,
  t: Pick<DeviceRiskTraits, 'os' | 'br' | 'pf' | 'scr' | 'dpr' | 'tp' | 'gpu'>,
  fonts: string[] | null,
  engine: 'v8' | 'jsc' | 'gecko' | null = jsEngine(),
): string[] {
  const out = new Set<string>();
  // Every browser on iOS runs WebKit's engine; Safari everywhere; Chromium browsers V8; Firefox Gecko.
  if (engine) {
    const want = t.os === 'iOS' || t.br === 'Safari' ? 'jsc'
      : t.br === 'Firefox' ? 'gecko'
      : ['Chrome', 'Edge', 'Opera', 'Samsung'].includes(t.br) ? 'v8' : null;
    if (want && engine !== want) out.add('ua_engine_mismatch');
  }
  const gpu = t.gpu || '';
  if (gpu) {
    // Safari on iOS always says "Apple GPU": a Mac's "Apple M2" behind an iPhone user agent is a desktop.
    if (t.os === 'iOS' && !/Apple GPU/i.test(gpu)) out.add('gpu_os_mismatch');
    if (t.os === 'Android' && DESKTOP_GPU.test(gpu)) out.add('gpu_os_mismatch');
    if (t.os === 'Windows' && /Apple GPU|Apple M\d|Mali-|PowerVR|Xclipse|Immortalis/i.test(gpu)) out.add('gpu_os_mismatch');
    if (t.os === 'macOS' && (/Direct3D|D3D11/i.test(gpu) || (PHONE_GPU.test(gpu) && !/Apple/i.test(gpu)))) out.add('gpu_os_mismatch');
  }
  // Fonts only one system ships (Office puts Calibri and Consolas on Macs too, so only these).
  if (fonts) {
    const has = (f: string) => fonts.includes(f);
    if ((t.os === 'macOS' || t.os === 'iOS' || t.os === 'Android') && has('Segoe UI')) out.add('fonts_os_mismatch');
    if ((t.os === 'Windows' || t.os === 'Android') && has('Apple Color Emoji') && has('Menlo')) out.add('fonts_os_mismatch');
  }
  // An iPhone or iPad user agent with a Mac's platform: a real iPhone says iPhone, an iPad says iPad
  // (an iPad asking for the desktop site sends a Mac user agent too, so it never lands here).
  if (t.os === 'iOS' && /^Mac/.test(t.pf || '')) out.add('ua_platform_mismatch');
  // A phone with no touch, a phone-sized screen it cannot have, or desktop input only.
  if (t.os === 'iOS' || t.os === 'Android') {
    let finePointerOnly = false;
    try { finePointerOnly = !!win.matchMedia && win.matchMedia('(any-pointer: fine)').matches && !win.matchMedia('(any-pointer: coarse)').matches; } catch { /* ignore */ }
    if (t.tp === 0 || finePointerOnly) out.add('mobile_desktop_mismatch');
    const long = Number(String(t.scr || '').split('x')[0]) || 0;
    // Every iPhone since the iPhone 4 has a 2x or 3x screen (page zoom can only raise it).
    if (t.os === 'iOS' && !/^iPad/.test(t.pf || '') && (long > 1000 || (t.dpr && t.dpr < 2))) out.add('mobile_desktop_mismatch');
  }
  return [...out].sort();
}

export function vmFindings(win: Window, gpu: string | null): string[] {
  const out = new Set<string>();
  const nav = win.navigator as Navigator & { userAgentData?: { brands?: Array<{ brand: string }> } };
  if (gpu && /SwiftShader|llvmpipe|softpipe|Software Rasterizer|Microsoft Basic Render|Mesa OffScreen/i.test(gpu)) out.add('soft_gpu');
  if (gpu && /VMware|VirtualBox|Parallels|QXL|Red Hat|virgl|Hyper-V|Citrix|bochs|UTM|Apple Paravirtual/i.test(gpu)) out.add('vm_gpu');
  // Android emulators (Android Studio, Genymotion, BlueStacks, Nox, LDPlayer, MuMu) name themselves in the renderer.
  if (gpu && /Android Emulator|Emulator OpenGL|Genymotion|BlueStacks|\bNox\b|LDPlayer|MuMu/i.test(gpu)) out.add('emulator');
  try { if (/HeadlessChrome|PhantomJS|SlimerJS/.test(nav.userAgent || '')) out.add('headless'); } catch { /* ignore */ }
  try { if ((nav.userAgentData?.brands || []).some((b) => /Headless/i.test(b.brand))) out.add('headless'); } catch { /* ignore */ }
  try { if (nav.webdriver === true) out.add('webdriver'); } catch { /* ignore */ }
  try { if (win.outerWidth === 0 && win.outerHeight === 0) out.add('zero_window'); } catch { /* ignore */ }
  try { if (nav.hardwareConcurrency === 1) out.add('one_core'); } catch { /* ignore */ }
  // Headless Chrome's default: an 800x600 screen and a window with no browser frame around the page.
  // Hiding the automation flag and changing the user agent leave both (real-tool test 2026-11-24).
  try {
    const scr = win.screen;
    const desktop = !(nav.maxTouchPoints > 0);
    // Headless Chrome's default only: a Safari or Tor window may be 800x600 too.
    const chromium = ['Chrome', 'Edge', 'Opera', 'Samsung'].includes(browserFamily(nav.userAgent || '').br) && !(nav as Navigator & { brave?: unknown }).brave;
    if (desktop && chromium && scr && scr.width === 800 && scr.height === 600 && win.outerHeight === win.innerHeight && win.outerWidth === win.innerWidth) out.add('headless_window');
  } catch { /* ignore */ }
  return [...out].sort();
}

/**
 * Playwright's own globals: its bindings (__playwright__binding__, __playwright__binding__controller__),
 * __pwInitScripts (1.48-1.52), the clock, WebSocket routes, WebAuthn, snapshots and the recorder's
 * __pw_recorder*. Exact names, never a "__pw" prefix: on a sign-in page "pw" is often the password
 * (a page's own __pwStrength or __pw_reset).
 */
const PLAYWRIGHT_GLOBAL = /^(?:__playwright|__pw(?:InitScripts|Clock|WebSocketBinding|WebAuthnBinding|SnapshotGlobals)$|__pw_recorder[A-Z])/;

/**
 * The marks automation tools leave on a page: Selenium's ChromeDriver
 * variables and its helper functions; Playwright's bindings (exposeFunction,
 * routeWebSocket, the clock, WebAuthn and the recorder: 1.53+ adds no global
 * otherwise) and its older init scripts; Puppeteer's bindings and exposed
 * functions, and its 800x600 viewport with the empty brands its
 * setUserAgent leaves; a Puppeteer or Playwright evaluate on the stack;
 * PhantomJS; Nightmare; Chrome's headless user agent or brand and its DOM
 * automation globals. `cdp`: the DevTools protocol's Runtime domain is
 * attached (cdpAttached), which drivers and AI agents do, and so does a
 * person with developer tools open: a hint, never proof. Names only, sorted.
 */
export function automationFindings(win: Window): string[] {
  const out = new Set<string>();
  const w = win as unknown as Record<string, unknown>;
  const doc = win.document as unknown as Record<string, unknown>;
  const has = (o: Record<string, unknown>, k: string) => { try { return k in o; } catch { return false; } };
  try {
    for (const k of Object.getOwnPropertyNames(win)) {
      if (/^cdc_[A-Za-z0-9]{10,}/.test(k) || /^\$?wdc_/.test(k)) out.add('selenium');
      if (PLAYWRIGHT_GLOBAL.test(k)) out.add('playwright');
      // The CDP binding behind every Puppeteer exposeFunction (puppeteer_<name>).
      if (/^puppeteer_/.test(k)) out.add('puppeteer');
    }
    for (const k of Object.keys(win.document)) if (/^\$?cdc_|^\$wdc_/.test(k)) out.add('selenium');
  } catch { /* ignore */ }
  for (const k of ['__selenium_unwrapped', '__selenium_evaluate', '__webdriver_evaluate', '__driver_evaluate', '__webdriver_unwrapped',
    '__driver_unwrapped', '__fxdriver_evaluate', '__fxdriver_unwrapped', '__webdriver_script_fn', '__webdriver_script_func',
    '_Selenium_IDE_Recorder', 'callSelenium', '_selenium', '__webdriverFunc']) {
    if (has(w, k) || has(doc, k)) out.add('selenium');
  }
  try { if (win.document.documentElement?.getAttribute('webdriver') !== null) out.add('selenium'); } catch { /* ignore */ }
  for (const k of ['__playwright__binding__', '__pwInitScripts', '__playwright_evaluation_script__', '__playwright']) if (has(w, k)) out.add('playwright');
  for (const k of ['callPhantom', '_phantom']) if (has(w, k)) out.add('phantomjs');
  if (has(w, '__nightmare')) out.add('nightmare');
  const nav = win.navigator as Navigator & { userAgentData?: { brands?: Array<{ brand?: unknown }> } };
  try { if (/HeadlessChrome/.test(nav.userAgent || '')) out.add('headless_chrome'); } catch { /* ignore */ }
  // Headless Chrome names itself in the brands too, and Chrome run for its own tests has DOM automation globals.
  try { if ((nav.userAgentData?.brands || []).some((b) => /HeadlessChrome/.test(String(b?.brand)))) out.add('headless_chrome'); } catch { /* ignore */ }
  if (has(w, 'domAutomation') || has(w, 'domAutomationController')) out.add('headless_chrome');
  // Puppeteer's default viewport (800x600) with the empty brands page.setUserAgent leaves; a Chromium browser always names some.
  try {
    const brands = nav.userAgentData?.brands;
    if (CHROMIUM_FAMILIES.includes(browserFamily(nav.userAgent || '').br) && Array.isArray(brands) && brands.length === 0
      && win.innerWidth === 800 && win.innerHeight === 600) out.add('puppeteer');
  } catch { /* ignore */ }
  for (const code of stackTools(ownStack())) out.add(code);
  // Through a fresh frame of the page: the source of functions the page's realm has and a blank one
  // lacks (exposed functions), and the DevTools protocol, past the page's console wrappers.
  const v8 = jsEngine() === 'v8';
  withBlankFrame(win, (frame) => {
    for (const code of exposedFunctionTools(win, frame)) out.add(code);
    // Only while the frame's console is the browser's own: an extension's logger put into every frame
    // could read the error itself (a false cdp) or swallow it.
    if (v8 && isNative((frame as Window & { console?: Console }).console?.debug) && cdpAttached(frame)) out.add('cdp');
  }, () => {
    // No frame: the page's own console, only while nothing wraps it (a wrapper may read the error itself).
    if (v8 && isNative((win as Window & { console?: Console }).console?.debug) && cdpAttached(win)) out.add('cdp');
  });
  return [...out].sort();
}

/**
 * This call's stack, deep enough to reach a driver's evaluate. Error.stackTraceLimit is V8's
 * (default 10): raised for this one error and put back; other engines never get the property.
 */
function ownStack(): string {
  const E = Error as ErrorConstructor & { stackTraceLimit?: number };
  const limit = E.stackTraceLimit;
  const raise = typeof limit === 'number' && limit < 50;
  try {
    if (raise) {
      try { E.stackTraceLimit = 50; } catch { /* a frozen Error keeps its own limit */ }
    }
    return String(new Error('').stack || '');
  } catch {
    return '';
  } finally {
    if (raise) {
      try { E.stackTraceLimit = limit; } catch { /* ignore */ }
    }
  }
}

/**
 * A Puppeteer evaluate on the stack (its sourceURL pptr:, before v13
 * __puppeteer_evaluation_script__) or a Playwright one (a UtilityScript method
 * in code evaluated with no URL, or the old __playwright_evaluation_script__):
 * the page's code was called by a driver (a click or a submit it made with
 * script). A page's own class of that name runs from its script's URL.
 */
export function stackTools(stack: string): string[] {
  const out: string[] = [];
  if (/\bpptr:|__puppeteer_evaluation_script__/.test(stack)) out.push('puppeteer');
  if (/\bUtilityScript\.[\w$]+ \((?![A-Za-z][\w+.-]*:\/\/)/.test(stack) || /__playwright_evaluation_script__/.test(stack)) out.push('playwright');
  return out;
}

/**
 * Functions the page has and a blank frame of it lacks, read with the blank
 * frame's own Function.prototype.toString (a page's patched one cannot hide
 * them): Puppeteer's exposeFunction wrapper says "This is the Puppeteer
 * binding", Playwright's (1.59 and older) "exposeBindingHandle supports a
 * single argument". Data properties only: no getter of the page is called.
 */
function exposedFunctionTools(win: Window, frame: Window): string[] {
  const out = new Set<string>();
  try {
    const blank = new Set(Object.getOwnPropertyNames(frame));
    const toSource = (frame as unknown as { Function: FunctionConstructor }).Function.prototype.toString;
    let seen = 0;
    for (const k of Object.getOwnPropertyNames(win)) {
      if (blank.has(k)) continue;
      seen += 1;
      if (seen > 300) break;
      let fn: unknown;
      try { fn = Object.getOwnPropertyDescriptor(win, k)?.value; } catch { continue; }
      if (typeof fn !== 'function') continue;
      let source = '';
      try { source = toSource.call(fn); } catch { continue; }
      if (source.includes('This is the Puppeteer binding')) out.add('puppeteer');
      if (source.includes('exposeBindingHandle supports a single argument')) out.add('playwright');
    }
  } catch { /* ignore */ }
  return [...out];
}

/**
 * Runs `work` with the window of a fresh same-origin about:blank frame of the
 * page, then removes the frame (nothing of it stays); `none` when there is no
 * DOM to put one in.
 */
function withBlankFrame(win: Window, work: (frame: Window) => void, none: () => void): void {
  let el: HTMLIFrameElement | null = null;
  let frame: Window | null = null;
  try {
    const doc = win.document;
    const parent = doc.documentElement || doc.body;
    if (parent) {
      el = doc.createElement('iframe');
      el.setAttribute('aria-hidden', 'true');
      el.tabIndex = -1;
      el.style.display = 'none';
      parent.appendChild(el);
      frame = el.contentWindow;
    }
  } catch {
    frame = null;
  }
  try {
    if (frame) work(frame);
    else none();
  } catch {
    /* ignore */
  } finally {
    try { el?.remove(); } catch { /* ignore */ }
  }
}

/**
 * Is the DevTools protocol's Runtime domain attached (Selenium, Puppeteer,
 * Playwright, CDP-driven AI agents such as the Claude app's browser, or
 * developer tools open)? With it on, a logged error is formatted by the
 * inspector: its stack is built (Error.prepareStackTrace runs) and its name is
 * read more than the console alone reads it (once). Both probes log through
 * `target`'s own console at the debug level (hidden by default) and leave
 * Error.prepareStackTrace as it was. The tag passes a fresh blank frame's
 * window, so the page's console wrappers (Sentry, Datadog, LogRocket) neither
 * swallow nor trigger them. V8 only: the caller checks the engine.
 */
export function cdpAttached(target: Window): boolean {
  const t = target as Window & { console?: Console; Error?: ErrorConstructor };
  const con = t.console;
  const debug = con?.debug;
  const E = t.Error;
  if (!con || typeof debug !== 'function' || typeof E !== 'function') return false;
  // A: the inspector builds the logged error's stack, so Error.prepareStackTrace sees it.
  try {
    const d = Object.getOwnPropertyDescriptor(E, 'prepareStackTrace');
    if (!d || d.configurable) {
      const before: unknown = d && 'value' in d ? d.value : undefined;
      let probe: unknown = null;
      let built = false;
      Object.defineProperty(E, 'prepareStackTrace', {
        configurable: true,
        writable: true,
        value(err: unknown, frames: unknown[]) {
          if (err === probe) { built = true; return ''; }
          if (typeof before === 'function') return (before as (e: unknown, f: unknown[]) => unknown)(err, frames);
          return [String(err), ...frames.map((f) => `    at ${String(f)}`)].join('\n');
        },
      });
      try {
        probe = new E('');
        debug.call(con, probe);
      } finally {
        if (d) Object.defineProperty(E, 'prepareStackTrace', d);
        else delete (E as ErrorConstructor & { prepareStackTrace?: unknown }).prepareStackTrace;
      }
      if (built) return true;
    }
  } catch { /* ignore */ }
  // B: the console reads a logged error's name once; the inspector reads it again. Three rounds, more than 1.5 a log.
  try {
    let reads = 0;
    class Probe extends E {}
    Object.defineProperty(Probe.prototype, 'name', { configurable: true, get() { reads += 1; return 'Error'; } });
    for (let i = 0; i < 3; i += 1) debug.call(con, new Probe(''));
    return reads / 3 > 1.5;
  } catch {
    return false;
  }
}

/** How a private window showed itself, where the browser lets that be seen (heuristic; null when not seen). */
export async function privateWindow(win: Window): Promise<string | null> {
  const nav = win.navigator as Navigator & { brave?: unknown; storage?: StorageManager & { getDirectory?: () => Promise<unknown> } };
  const ua = nav.userAgent || '';
  const { br } = browserFamily(ua);
  try {
    if (br === 'Firefox' && win.isSecureContext && !('serviceWorker' in nav)) return 'firefox_no_sw';
    if (br === 'Safari' && nav.storage && typeof nav.storage.getDirectory === 'function') {
      try {
        await nav.storage.getDirectory();
      } catch (err) {
        if (String((err as Error)?.message || '').includes('unknown transient reason')) return 'safari_opfs';
      }
      return null;
    }
    if ((br === 'Chrome' || br === 'Edge' || br === 'Opera' || br === 'Samsung') && nav.storage?.estimate) {
      const { quota } = await nav.storage.estimate();
      const heap = (win.performance as Performance & { memory?: { jsHeapSizeLimit?: number } })?.memory?.jsHeapSizeLimit || 1073741824;
      // A private window's quota is tied to memory; a normal one to the disk.
      if (typeof quota === 'number' && quota > 0 && quota < heap * 2) return 'chromium_quota';
    }
  } catch { /* ignore */ }
  return null;
}

function storageFindings(win: Window): DeviceRiskFindings['storage'] {
  const out = { ls: false, idb: false, cookie: false };
  try { const k = '__tq_dr'; win.localStorage.setItem(k, '1'); win.localStorage.removeItem(k); out.ls = true; } catch { /* ignore */ }
  try { out.idb = typeof win.indexedDB !== 'undefined' && !!win.indexedDB; } catch { /* ignore */ }
  try { out.cookie = win.navigator.cookieEnabled === true; } catch { /* ignore */ }
  return out;
}

function pageOrigin(win: Window): string {
  try { const o = win.location.origin; return o && o !== 'null' ? o : ''; } catch { return ''; }
}

/** `location.pathname` only: never the query string, the fragment, the full address, the title or the referrer. */
function pagePathname(win: Window): string | null {
  try { const p = win.location.pathname; return typeof p === 'string' ? p : null; } catch { return null; }
}

/**
 * The page of a report built without a challenge answer (collect, report): a label, or the automatic path
 * only when `pagePath: true` (collect cannot ask Touchque for the page mode). Read now, synchronously.
 */
function pageWithoutAnswer(options: DeviceRiskCollectOptions, win: Window): ReportPage {
  try {
    return resolvePage({
      explicit: validLabel(options.page),
      pathname: options.pagePath === true ? pagePathname(win) : null,
      pageMode: options.pagePath === true ? 'path' : null,
    });
  } catch {
    return NO_PAGE;
  }
}

/** Builds the report. Never throws: every part fails soft. */
export async function buildDeviceRiskReport(options: DeviceRiskCollectOptions, win: Window = window): Promise<DeviceRiskReport> {
  return (await buildReport(options, win, pageWithoutAnswer(options, win))).report;
}

/** The report and the body it carries (identify remembers the body's s.auto for late evidence). */
async function buildReport(options: DeviceRiskCollectOptions, win: Window, page: ReportPage): Promise<{ report: DeviceRiskReport; body: DeviceRiskBody }> {
  const started = Date.now();
  const timeoutMs = options.timeoutMs ?? 1500;
  const purpose: DeviceRiskPurpose = DEVICE_RISK_PURPOSES.includes(options.purpose) ? options.purpose : 'sign_in';
  const { traits, canvasRaw, gpuRaw, fonts } = await collectTraits(win);
  const [audio, priv] = await Promise.all([
    within(audioSignature(), timeoutMs, null),
    within(privateWindow(win), timeoutMs, null),
  ]);
  traits.au = await hex16(audio);
  let cvNoise = false;
  try {
    const again = canvasSignature();
    cvNoise = !!canvasRaw && !!again && again !== canvasRaw;
  } catch { /* ignore */ }
  const nav = win.navigator as Navigator & { brave?: unknown };
  const body: DeviceRiskBody = {
    v: 1,
    p: purpose,
    aud: pageOrigin(win),
    // The page (3.3.0), right after aud: inside the text the seal covers.
    ...(page.pg !== null && page.pgs !== null && { pg: page.pg, pgs: page.pgs }),
    iat: Math.floor(Date.now() / 1000),
    nonce: randomNonce(),
    sid: readOrCreateDeviceId(),
    ...(typeof options.challenge === 'string' && options.challenge && { ch: options.challenge }),
    tv: REPORT_TAG_VERSION,
    t: traits,
    s: {
      tamper: [...new Set([...tamperFindings(win), ...consistencyFindings(win, traits, fonts)])].sort(),
      vm: vmFindings(win, gpuRaw),
      // Automation tools, and what the page watchers saw (AI agents, CDP input; 3.2.0).
      auto: [...new Set([...automationFindings(win), ...pageMarks(win)])].sort(),
      priv,
      brave: isBrave(win),
      cvNoise,
      storage: storageFindings(win),
    },
    ms: Date.now() - started,
  };
  const text = JSON.stringify(body);
  const report: DeviceRiskReport = { v: 1, body: text };
  const key = options.browserKey === undefined ? defaultBrowserKey : options.browserKey;
  if (key && typeof key.sealDevice === 'function') {
    try {
      const digest = await digestHex(text);
      if (!digest.weak) {
        const bytes = new Uint8Array(digest.hex.match(/../g)!.map((b) => parseInt(b, 16)));
        const seal = await key.sealDevice(base64url(bytes));
        if (seal) report.seal = seal;
      }
    } catch { /* unsealed */ }
  }
  return { report, body };
}

/** The tag's version, in every report (tv). */
export const REPORT_TAG_VERSION = '3.3.0';

/**
 * Brave: its `navigator.brave` object, and on Chromium its own brand in the
 * client hints (a page that only adds `navigator.brave` to get Brave's lighter
 * matching is not Brave; the server checks the request's brands too).
 */
function isBrave(win: Window): boolean {
  const nav = win.navigator as Navigator & { brave?: unknown; userAgentData?: { brands?: Array<{ brand: string }> } };
  if (typeof nav.brave !== 'object' || nav.brave === null) return false;
  const brands = nav.userAgentData?.brands;
  return !Array.isArray(brands) || brands.length === 0 || brands.some((b) => /Brave/i.test(b.brand));
}

const SITE_KEY = /^tqpk_[A-Za-z0-9_-]{32}$/;
const DEFAULT_API = 'https://api.touchque.com';

/**
 * What a page may add to its identification afterwards (late evidence, 3.2.0):
 * the AI agent driving it, an automation tool, and the signs of software
 * driving it. Touchque takes these codes and drops any other.
 */
export const LATE_EVIDENCE_CODES: readonly string[] = [...AGENT_CODES, 'selenium', 'playwright', 'puppeteer', 'phantomjs',
  'nightmare', 'headless_chrome', 'cdp', 'cdp_input', 'input_no_focus', 'insert_text_bulk', 'scripted_click'];
/** Late evidence updates per identification (Touchque takes no more). */
export const LATE_MAX_UPDATES = 5;
/** Touchque adds late evidence to an identification for 15 minutes. */
const LATE_WINDOW_MS = 15 * 60 * 1000;
/** New codes come in bursts (a click: cdp_input, then input_no_focus 100 ms later): one update for them. */
const LATE_DEBOUNCE_MS = 300;
/** Identifications a page keeps adding to: one per purpose, and the one before a refresh. */
const LATE_KEEP = 4;

interface LateTarget {
  requestId: string;
  siteKey: string;
  base: string;
  doFetch: typeof fetch;
  at: number;
  /** The codes Touchque has for it: its report's s.auto, and those sent since. */
  sent: Set<string>;
  updates: number;
  /** Touchque refused it for good (not found, expired, another network, its updates used). */
  closed: boolean;
}

export function createDeviceRisk(win?: Window): DeviceRisk {
  const target = () => win ?? window;
  const late: LateTarget[] = [];
  let lateTimer: ReturnType<typeof setTimeout> | null = null;

  /** What the page found, of the late evidence codes (`full`: the automation checks too, as at a submit). */
  const lateCodes = (full: boolean): string[] => {
    const w = target();
    const codes = new Set(pageMarks(w));
    if (full) for (const c of automationFindings(w)) codes.add(c);
    return [...codes].filter((c) => LATE_EVIDENCE_CODES.includes(c)).sort();
  };
  const live = () => {
    const now = Date.now();
    return late.filter((t) => !t.closed && t.updates < LATE_MAX_UPDATES && now - t.at < LATE_WINDOW_MS);
  };
  /** One update with the codes `t` does not have yet. `outlive`: the page may be going away (a submit). */
  const sendLate = (t: LateTarget, codes: string[], outlive: boolean) => {
    const fresh = codes.filter((c) => !t.sent.has(c));
    if (!fresh.length || t.closed || t.updates >= LATE_MAX_UPDATES) return;
    t.updates += 1;
    for (const c of fresh) t.sent.add(c);
    const url = `${t.base}/device-risk/identify`;
    const body = JSON.stringify({ siteKey: t.siteKey, requestId: t.requestId, late: { auto: fresh } });
    const unsent = () => { for (const c of fresh) t.sent.delete(c); };
    // keepalive: it finishes after the page has gone. Cookies only to the page's own origin (a
    // first-party /_tq/ proxy), as identify does there; none to api.touchque.com. No Referer (3.3.0):
    // a beacon cannot leave it out, so the update is always this fetch.
    Promise.resolve()
      .then(() => t.doFetch.call(globalThis, url, {
        method: 'POST', headers: { 'Content-Type': 'text/plain' }, body, credentials: 'same-origin', keepalive: true,
        referrerPolicy: 'no-referrer',
      }))
      .then(async (res) => {
        const status = typeof res?.status === 'number' ? res.status : 0;
        if (status >= 200 && status < 300) return;
        let code = '';
        if (status === 409) {
          try { code = String(((await res.json()) as { code?: unknown } | null)?.code || ''); } catch { /* no body */ }
        }
        // Busy, or two updates at once: the codes go with the next one. Any other refusal is final.
        if (status === 429 || status >= 500 || status === 0 || code === 'late_conflict') unsent();
        else t.closed = true;
      }, unsent)
      .catch(() => { /* never an unhandled rejection on the page */ });
  };
  const sendPending = () => {
    lateTimer = null;
    const targets = live();
    if (!targets.length) return;
    const codes = lateCodes(false);
    for (const t of targets) sendLate(t, codes, false);
  };
  const schedule = () => {
    if (!late.length) return;
    if (lateTimer) clearTimeout(lateTimer);
    lateTimer = setTimeout(sendPending, LATE_DEBOUNCE_MS);
  };
  // The watchers start with Device risk on the page (once per window), so an agent's marks that
  // come before the first identification are seen too.
  const pageWin = win ?? (typeof window !== 'undefined' ? window : undefined);
  if (pageWin) startAgentMarks(pageWin);
  // An instance hears new codes once it has an identification to add them to (one that never
  // identifies, such as the shared `deviceRisk` beside the tag's own, adds no listener).
  let listening = false;
  const remember = (t: LateTarget) => {
    late.push(t);
    while (late.length > LATE_KEEP) late.shift();
    if (!listening && pageWin) {
      listening = true;
      onPageMarks(pageWin, schedule);
    }
    // What appeared while the report was on its way.
    schedule();
  };

  /** The encoded report, the s.auto and the page it carries. */
  const collectWith = async (options: DeviceRiskCollectOptions, page: ReportPage): Promise<{ encoded: string; auto: string[]; page: ReportPage }> => {
    try {
      const { report, body } = await buildReport(options, target(), page);
      let plain: DeviceRiskReport = report;
      let encoded = encodeJson(plain);
      if (encoded.length > MAX_ENCODED) {
        // A long GPU name: cut it. The seal covers the whole body, so the cut report goes unsealed.
        const cut = JSON.parse(report.body) as DeviceRiskBody;
        cut.t.gpu = cut.t.gpu ? cut.t.gpu.slice(0, 48) : null;
        plain = { v: 1, body: JSON.stringify(cut) };
        encoded = encodeJson(plain);
      }
      // Encrypted for Touchque (envelope.ts); the plain report only without WebCrypto.
      if (options.encrypt === false) return { encoded, auto: body.s.auto, page };
      return { encoded: (await sealReport(JSON.stringify(plain))) || encoded, auto: body.s.auto, page };
    } catch {
      return { encoded: encodeJson({ v: 1, body: JSON.stringify({ v: 1, p: options.purpose, error: true }) }), auto: [], page: NO_PAGE };
    }
  };

  const api: DeviceRisk = {
    report: (options) => buildDeviceRiskReport(options, target()),
    async identify(options) {
      // The page's path is read now, before any wait (3.3.0): a single-page app that moves on while
      // Touchque answers the challenge cannot give this identification the next page.
      // No window (a server render, a worker): no path, and identify goes on to its own checks.
      let pathname: string | null = null;
      try { pathname = pagePathname(target()); } catch { /* no window */ }
      if (!options || typeof options.siteKey !== 'string' || !SITE_KEY.test(options.siteKey)) {
        throw new Error('deviceRisk.identify: siteKey must be your workspace\'s Device risk site key (tqpk_…)');
      }
      const base = (options.apiBaseUrl || DEFAULT_API).replace(/\/+$/, '');
      if (!/^https?:\/\/[^/]/i.test(base)) throw new Error('deviceRisk.identify: apiBaseUrl must be an absolute URL, e.g. https://api.touchque.com');
      const doFetch = (options.fetch ?? (typeof fetch !== 'undefined' ? fetch : undefined));
      if (!doFetch) throw new Error('deviceRisk.identify: no `fetch` available, pass `fetch` in the options.');
      try {
        // Touchque's fresh value first (3.1.0): the report carries it, so it can't be built ahead
        // of time or elsewhere. Without an answer in time the report goes without one.
        // The answer also says the workspace's page mode (3.3.0): under label_only or off no path is sent.
        const answer = await within((async () => {
          const r = await doFetch.call(globalThis, `${base}/device-risk/identify`, {
            method: 'POST', headers: { 'Content-Type': 'text/plain' }, credentials: 'same-origin',
            // No Referer (3.3.0): a first-party proxy never gets the page's full address, query string included.
            referrerPolicy: 'no-referrer',
            body: JSON.stringify({ siteKey: options.siteKey, challenge: true }),
          });
          const out = r.ok ? await r.json().catch(() => null) as { challenge?: unknown; pageMode?: unknown } | null : null;
          return out && typeof out.challenge === 'string' ? { challenge: out.challenge, pageMode: pageModeOf(out.pageMode) } : null;
        })().catch(() => null), options.timeoutMs ?? 1500, null);
        const pageMode = answer ? answer.pageMode : null;
        let page: ReportPage = NO_PAGE;
        try {
          page = resolvePage({ explicit: validLabel(options.page), pathname, pageMode, pagePath: options.pagePath });
        } catch { /* no page */ }
        const { encoded: report, auto, page: sent } = await collectWith({ ...options, challenge: answer ? answer.challenge : null }, page);
        // text/plain: a simple request, so no CORS preflight.
        const res = await doFetch.call(globalThis, `${base}/device-risk/identify`, {
          method: 'POST',
          headers: { 'Content-Type': 'text/plain' },
          body: JSON.stringify({ siteKey: options.siteKey, report, ...(options.pageView && { view: true }) }),
          // Only to the page's own origin (a first-party /_tq/ proxy): Touchque's HttpOnly
          // first-party cookie goes there and back. To api.touchque.com it sends no cookie.
          credentials: 'same-origin',
          referrerPolicy: 'no-referrer',
        });
        const out = await res.json().catch(() => null) as Partial<DeviceRiskIdentification> & { code?: string } | null;
        if (!res.ok || !out || typeof out.visitorId !== 'string' || typeof out.requestId !== 'string') {
          logWarn(`Touchque deviceRisk.identify: ${out?.code || res.status}`);
          return null;
        }
        // Late evidence (3.2.0): what the page finds from now on goes to this identification. Extra:
        // it never costs the page the identification it got.
        try {
          remember({ requestId: out.requestId, siteKey: options.siteKey, base, doFetch, at: Date.now(), sent: new Set(auto), updates: 0, closed: false });
        } catch { /* no late evidence for this one */ }
        return {
          visitorId: out.visitorId,
          requestId: out.requestId,
          confidence: typeof out.confidence === 'number' ? out.confidence : 0,
          page: sent.pg,
          pageSource: sent.pgs,
          pageMode,
        };
      } catch (err) {
        logWarn(`Touchque deviceRisk.identify: Touchque could not be reached (${errorText(err)})`);
        return null;
      }
    },
    flush() {
      try {
        if (lateTimer) clearTimeout(lateTimer);
        lateTimer = null;
        const targets = live();
        if (!targets.length) return;
        // At a submit the automation checks run again too: a driver or an agent may have attached since.
        const codes = lateCodes(true);
        for (const t of targets) sendLate(t, codes, true);
      } catch { /* never break the page's submit */ }
    },
    async collect(options) {
      // Read now, before any wait: a label, or the cleaned path only with pagePath: true.
      let page: ReportPage = NO_PAGE;
      try { page = pageWithoutAnswer(options, target()); } catch { /* no window: no page */ }
      return (await collectWith(options, page)).encoded;
    },
  };
  return api;
}

/** Device risk for this page (the shared browser key seals it). */
export const deviceRisk: DeviceRisk = createDeviceRisk();
