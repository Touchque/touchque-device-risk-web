import { describe, test, expect, beforeEach, afterEach, vi } from 'vitest';
import {
  installDeviceRiskTag, installFromScript, REQUEST_ID_FIELD, REFRESH_AFTER_MS, AFTER_SUBMIT_MS, DEVICE_EVENT,
  NEW_PAGE_EVERY_MS, MAX_PAGE_SLOTS,
  type TouchqueDevice,
} from './deviceRiskTag';
import { resolvePage, type DeviceRiskPageMode } from './pagePath';
import type { DeviceRiskIdentifyOptions } from './deviceRisk';
import { setTouchqueLogger } from './log';
import { pageMarks, startAgentMarks, stopAgentMarks } from './agentMarks';

const SITE_KEY = `tqpk_${'a'.repeat(32)}`;

/** A fake identify: a new requestId per call, the options it was called with. */
function fakeRisk() {
  const calls: DeviceRiskIdentifyOptions[] = [];
  let n = 0;
  return {
    calls,
    identify: vi.fn(async (options: DeviceRiskIdentifyOptions) => {
      calls.push(options);
      n += 1;
      return { visitorId: 'tqv_visitor', requestId: `dre_${options.purpose}_${n}`, confidence: 0.99, page: null, pageSource: null, pageMode: null };
    }),
  };
}

const field = (form: Element) => form.querySelector<HTMLInputElement>(`input[name="${REQUEST_ID_FIELD}"]`);
const flush = async () => { for (let i = 0; i < 5; i += 1) await Promise.resolve(); };

let device: TouchqueDevice | null = null;

beforeEach(() => {
  document.body.innerHTML = '';
  delete (window as Window & { TouchqueDevice?: unknown }).TouchqueDevice;
});
afterEach(() => {
  device?.stop();
  device = null;
  vi.useRealTimers();
});

describe('the Device risk script tag', () => {
  test('identifies once on load and puts the requestId into every form', async () => {
    document.body.innerHTML = '<form id="a"><input name="email"></form><form id="b"></form>';
    const risk = fakeRisk();
    device = installDeviceRiskTag({ siteKey: SITE_KEY, purpose: 'sign_in' }, { deviceRisk: risk });
    const id = await device.ready;
    await flush();
    expect(id?.requestId).toBe('dre_sign_in_1');
    expect(risk.calls).toHaveLength(1);
    expect(risk.calls[0]).toMatchObject({ siteKey: SITE_KEY, purpose: 'sign_in', pageView: true });
    for (const f of document.querySelectorAll('form')) {
      expect(field(f)?.type).toBe('hidden');
      expect(field(f)?.value).toBe('dre_sign_in_1');
    }
    expect(device.requestId).toBe('dre_sign_in_1');
    expect(device.visitorId).toBe('tqv_visitor');
  });

  test('forms added later get the field; a form\'s own data-touchque-purpose gets its own identification', async () => {
    const risk = fakeRisk();
    device = installDeviceRiskTag({ siteKey: SITE_KEY }, { deviceRisk: risk });
    await device.ready;
    const later = document.createElement('form');
    document.body.appendChild(later);
    const signup = document.createElement('div');
    signup.innerHTML = '<form data-touchque-purpose="sign_up"><input name="touchque_request_id" value=""></form>';
    document.body.appendChild(signup);
    await flush();
    await flush();
    expect(field(later)?.value).toBe('dre_sign_in_1');
    const own = signup.querySelector('form')!;
    expect(own.querySelectorAll(`input[name="${REQUEST_ID_FIELD}"]`)).toHaveLength(1); // its own field is used
    expect(field(own)?.value).toBe('dre_sign_up_2');
    expect(risk.calls.map((c) => c.purpose)).toEqual(['sign_in', 'sign_up']);
  });

  test('a new identification before the 15 minutes run out, and after each submit; a hidden tab waits', async () => {
    vi.useFakeTimers();
    let clock = 0;
    document.body.innerHTML = '<form></form>';
    const risk = fakeRisk();
    const events: string[] = [];
    document.addEventListener(DEVICE_EVENT, (e) => events.push((e as CustomEvent).detail.requestId));
    device = installDeviceRiskTag({ siteKey: SITE_KEY }, { deviceRisk: risk, now: () => clock });
    await device.ready;
    await flush();
    const form = document.querySelector('form')!;
    expect(field(form)?.value).toBe('dre_sign_in_1');

    clock = REFRESH_AFTER_MS;
    await vi.advanceTimersByTimeAsync(REFRESH_AFTER_MS);
    expect(field(form)?.value).toBe('dre_sign_in_2');

    form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    // The submitted form carries its requestId, how the pointer moved and how the page was typed into.
    expect(field(form)?.value).toMatch(/^dre_sign_in_2\.1[A-Za-z0-9_-]{17}\.1[A-Za-z0-9_-]{16}$/);
    expect(device.value()).toBe(field(form)?.value);
    await vi.advanceTimersByTimeAsync(AFTER_SUBMIT_MS);
    expect(field(form)?.value).toBe('dre_sign_in_3');

    Object.defineProperty(document, 'visibilityState', { value: 'hidden', configurable: true });
    await vi.advanceTimersByTimeAsync(REFRESH_AFTER_MS);
    expect(risk.calls).toHaveLength(3);
    Object.defineProperty(document, 'visibilityState', { value: 'visible', configurable: true });
    document.dispatchEvent(new Event('visibilitychange'));
    await flush();
    expect(field(form)?.value).toBe('dre_sign_in_4');
    expect(events).toEqual(['dre_sign_in_1', 'dre_sign_in_2', 'dre_sign_in_3', 'dre_sign_in_4']);
  });

  test('the pointer summary: on submit after the requestId, left out with pointer: false', async () => {
    document.body.innerHTML = '<form><button>Go</button></form>';
    const pointer = { summary: vi.fn(), encode: () => '1CCABA__A__A__ACAA', stop: vi.fn() };
    device = installDeviceRiskTag({ siteKey: SITE_KEY }, { deviceRisk: fakeRisk(), pointer, input: null });
    await device.ready;
    const form = document.querySelector('form')!;
    form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    expect(field(form)?.value).toBe('dre_sign_in_1.1CCABA__A__A__ACAA');
    // 26 + 1 + 18: inside the 64 characters every server SDK passes on.
    expect(field(form)!.value.length).toBeLessThanOrEqual(64);
    device.stop();
    expect(pointer.stop).toHaveBeenCalled();

    document.body.innerHTML = '<form></form>';
    device = installDeviceRiskTag({ siteKey: SITE_KEY, pointer: false }, { deviceRisk: fakeRisk() });
    await device.ready;
    document.querySelector('form')!.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    expect(field(document.querySelector('form')!)?.value).toBe('dre_sign_in_1');
    expect(device.value()).toBe('dre_sign_in_1');
  });

  test('the input summary: after the pointer summary and a second dot, inside 64 characters; never without the pointer summary', async () => {
    document.body.innerHTML = '<form><button>Go</button></form>';
    const pointer = { summary: vi.fn(), encode: () => '1CCABA__A__A__ACAA', stop: vi.fn() };
    const input = { summary: vi.fn(), encode: () => '1AAAAA__A__A__AAA', stop: vi.fn() };
    device = installDeviceRiskTag({ siteKey: SITE_KEY }, { deviceRisk: fakeRisk(), pointer, input });
    await device.ready;
    const form = document.querySelector('form')!;
    form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    // A real requestId is 26 characters: 26 + 1 + 18 + 1 + 17 = 63.
    expect(field(form)?.value).toBe('dre_sign_in_1.1CCABA__A__A__ACAA.1AAAAA__A__A__AAA');
    expect(`dre_${'x'.repeat(22)}.1CCABA__A__A__ACAA.1AAAAA__A__A__AAA`.length).toBeLessThanOrEqual(64);
    device.stop();
    expect(input.stop).toHaveBeenCalled();

    document.body.innerHTML = '<form></form>';
    device = installDeviceRiskTag({ siteKey: SITE_KEY }, { deviceRisk: fakeRisk(), pointer: null, input });
    await device.ready;
    expect(device.value()).toBe('dre_sign_in_1');
  });

  test('a form sent with no press, tap or key from the person: scripted_click; what the page found goes at once (3.2.0)', async () => {
    document.body.innerHTML = '<form><input name="email"><button>Go</button></form>';
    // The test's events stand for the person's own.
    stopAgentMarks(window);
    startAgentMarks(window, { trusted: () => true });
    try {
      const risk = { ...fakeRisk(), flush: vi.fn() };
      device = installDeviceRiskTag({ siteKey: SITE_KEY }, { deviceRisk: risk, pointer: null });
      await device.ready;
      const form = document.querySelector('form')!;
      form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      expect(pageMarks(window)).toContain('scripted_click');
      expect(risk.flush).toHaveBeenCalledTimes(1);
      // The field keeps its format: the requestId (and the summaries when on).
      expect(field(form)?.value).toBe('dre_sign_in_1');

      stopAgentMarks(window);
      startAgentMarks(window, { trusted: () => true });
      form.querySelector('input')!.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
      form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      expect(pageMarks(window)).not.toContain('scripted_click');
      expect(risk.flush).toHaveBeenCalledTimes(2);
    } finally {
      stopAgentMarks(window);
    }
  });

  test('Touchque unreachable: ready is null, the field is empty, the page goes on', async () => {
    document.body.innerHTML = '<form></form>';
    device = installDeviceRiskTag({ siteKey: SITE_KEY }, { deviceRisk: { identify: vi.fn(async () => null) } });
    expect(await device.ready).toBeNull();
    await flush();
    expect(field(document.querySelector('form')!)?.value).toBe('');
    expect(device.requestId).toBeNull();
  });

  test('from its script element: data-site-key, data-purpose and data-api; once per page; no site key warns', async () => {
    const fetchMock = vi.fn(async () => new Response(JSON.stringify({ visitorId: 'tqv_x', requestId: 'dre_from_script_0000000', confidence: 0.6 }), { status: 200 }));
    vi.stubGlobal('fetch', fetchMock);
    vi.spyOn(HTMLCanvasElement.prototype, 'getContext').mockReturnValue(null as never);
    const script = document.createElement('script');
    script.setAttribute('data-site-key', SITE_KEY);
    script.setAttribute('data-purpose', 'password_reset');
    script.setAttribute('data-api', 'http://localhost:5001');
    document.head.appendChild(script);
    device = installFromScript(script);
    expect(installFromScript(script)).toBe(device);
    expect((window as Window & { TouchqueDevice?: TouchqueDevice }).TouchqueDevice).toBe(device);
    expect((await device.ready)?.requestId).toBe('dre_from_script_0000000');
    // 3.1.0: first Touchque's fresh value, then the report.
    const [askUrl, ask] = fetchMock.mock.calls[0] as unknown as [string, RequestInit];
    expect(askUrl).toBe('http://localhost:5001/device-risk/identify');
    expect(JSON.parse(String(ask.body))).toEqual({ siteKey: SITE_KEY, challenge: true });
    const [url, init] = fetchMock.mock.calls[1] as unknown as [string, RequestInit];
    expect(url).toBe('http://localhost:5001/device-risk/identify');
    expect(JSON.parse(String(init.body))).toMatchObject({ siteKey: SITE_KEY, view: true });
    vi.unstubAllGlobals();

    delete (window as Window & { TouchqueDevice?: unknown }).TouchqueDevice;
    script.remove();
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    try {
      // Silent by default: a page's console stays clean.
      const bare = installFromScript(document.createElement('script'));
      expect(await bare.ready).toBeNull();
      expect(warn).not.toHaveBeenCalled();
      // data-debug on the tag says it.
      delete (window as Window & { TouchqueDevice?: unknown }).TouchqueDevice;
      const debug = document.createElement('script');
      debug.setAttribute('data-debug', '');
      expect(await installFromScript(debug).ready).toBeNull();
      expect(warn).toHaveBeenCalledWith(expect.stringContaining('data-site-key'));
    } finally {
      setTouchqueLogger(null);
      warn.mockRestore();
    }
  });
});

describe('pages (3.3.0)', () => {
  /** A fake identify that answers like Touchque under `pageMode`: the page it would have sent. */
  function pageRisk(pageMode: DeviceRiskPageMode | null = 'path', failFirst = 0) {
    const calls: DeviceRiskIdentifyOptions[] = [];
    /** The page each call's identification carried (what Touchque stores). */
    const pages: Array<string | null> = [];
    let n = 0;
    return {
      calls,
      pages,
      identify: vi.fn(async (options: DeviceRiskIdentifyOptions) => {
        calls.push(options);
        n += 1;
        const { pg, pgs } = resolvePage({ explicit: options.page ?? null, pathname: window.location.pathname, pageMode, pagePath: options.pagePath });
        pages.push(pg);
        if (n <= failFirst) return null; // Touchque could not be reached
        return { visitorId: 'tqv_visitor', requestId: `dre_${n}`, confidence: 0.99, page: pg, pageSource: pgs, pageMode };
      }),
    };
  }
  const focus = (el: Element) => el.dispatchEvent(new FocusEvent('focusin', { bubbles: true }));
  const submit = (form: Element) => form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
  let clock = 0;
  const later = async (ms: number) => { clock += ms; await vi.advanceTimersByTimeAsync(ms); };

  beforeEach(() => {
    vi.useFakeTimers();
    clock = 0;
    window.history.pushState({}, '', '/shop/login');
  });
  afterEach(() => {
    window.history.pushState({}, '', '/');
    setTouchqueLogger(null);
  });

  test('the load identification carries the tag\'s data-page; a form\'s data-touchque-page beats it on focus', async () => {
    document.body.innerHTML = '<form id="plain"><input></form><form id="checkout" data-touchque-page="checkout-login"><input></form>';
    const risk = pageRisk();
    device = installDeviceRiskTag({ siteKey: SITE_KEY, page: 'login' }, { deviceRisk: risk, pointer: null, now: () => clock });
    await device.ready;
    expect(risk.calls[0]).toMatchObject({ page: 'login', pagePath: false });
    expect(device.page).toBe('login');
    const checkout = document.getElementById('checkout')!;
    // Before its own identification, the form carries the newest value of its purpose.
    expect(field(checkout)?.value).toBe('dre_1');
    // A new page waits for its form's focus (never a scan alone), at most one every 5 seconds.
    await later(NEW_PAGE_EVERY_MS);
    expect(risk.calls).toHaveLength(1);
    focus(checkout.querySelector('input')!);
    await later(0);
    expect(risk.calls).toHaveLength(2);
    expect(risk.calls[1]).toMatchObject({ purpose: 'sign_in', page: 'checkout-login', pagePath: false });
    expect(field(checkout)?.value).toBe('dre_2');
    expect(field(document.getElementById('plain')!)?.value).toBe('dre_1');
    expect(device.value(undefined, 'checkout-login')).toBe('dre_2');
    expect(device.value()).toBe('dre_1');
  });

  test('the automatic path: identify reads it itself; data-page-path="off" (pagePath: false) never sends it', async () => {
    document.body.innerHTML = '<form><input></form>';
    const risk = pageRisk();
    const events: Array<{ page: unknown; pageSource: unknown }> = [];
    document.addEventListener(DEVICE_EVENT, (e) => events.push((e as CustomEvent).detail));
    device = installDeviceRiskTag({ siteKey: SITE_KEY }, { deviceRisk: risk, pointer: null, now: () => clock });
    await device.ready;
    expect(risk.calls[0].page).toBeUndefined();
    expect(risk.calls[0].pagePath).toBeUndefined();
    expect(device.page).toBe('/shop/login');
    expect(events.at(-1)).toMatchObject({ page: '/shop/login', pageSource: 'path' });
    device.stop();

    const off = pageRisk();
    device = installDeviceRiskTag({ siteKey: SITE_KEY, pagePath: false }, { deviceRisk: off, pointer: null, now: () => clock });
    expect((await device.ready)?.page).toBeNull();
    expect(off.calls[0]).toMatchObject({ pagePath: false });
    expect(off.calls[0].page).toBeUndefined();
    expect(device.page).toBeNull();
  });

  test('from its script element: data-page and data-page-path="off"', async () => {
    const script = document.createElement('script');
    script.setAttribute('data-site-key', SITE_KEY);
    script.setAttribute('data-page', 'checkout-login');
    script.setAttribute('data-page-path', 'off');
    script.setAttribute('data-api', 'http://localhost:5001');
    const fetchMock = vi.fn(async (_u: string, init: RequestInit) => new Response(JSON.stringify(JSON.parse(String(init.body)).challenge
      ? { challenge: 'ch1.1.x.y', pageMode: 'path' }
      : { visitorId: 'tqv_x', requestId: 'dre_from_script_0000000', confidence: 0.6 }), { status: 200 }));
    vi.stubGlobal('fetch', fetchMock);
    vi.spyOn(HTMLCanvasElement.prototype, 'getContext').mockReturnValue(null as never);
    vi.useRealTimers();
    try {
      device = installFromScript(script);
      const id = await device.ready;
      expect(id).toMatchObject({ requestId: 'dre_from_script_0000000', page: 'checkout-login', pageSource: 'label', pageMode: 'path' });
      for (const call of fetchMock.mock.calls) expect((call as unknown as [string, RequestInit])[1].referrerPolicy).toBe('no-referrer');
      // data-page-path="off" without a label: no page although Touchque allows paths.
      const again = async (attrs: Record<string, string>) => {
        device?.stop();
        delete (window as Window & { TouchqueDevice?: unknown }).TouchqueDevice;
        const el = document.createElement('script');
        el.setAttribute('data-site-key', SITE_KEY);
        el.setAttribute('data-api', 'http://localhost:5001');
        for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
        device = installFromScript(el);
        return device.ready;
      };
      expect(await again({ 'data-page-path': 'off' })).toMatchObject({ page: null, pageSource: null, pageMode: 'path' });
      expect(await again({})).toMatchObject({ page: '/shop/login', pageSource: 'path', pageMode: 'path' });
    } finally {
      vi.unstubAllGlobals();
    }
  });

  test('a single-page app: a form rendered after a route change gets its own identification on focus', async () => {
    document.body.innerHTML = '<form id="first"><input></form>';
    const risk = pageRisk();
    device = installDeviceRiskTag({ siteKey: SITE_KEY }, { deviceRisk: risk, pointer: null, now: () => clock });
    await device.ready;
    window.history.pushState({}, '', '/app/reset/abc123XYZtoken9');
    const next = document.createElement('form');
    next.innerHTML = '<input name="password">';
    document.body.appendChild(next);
    await later(0);
    // The scan fills it with the newest value of its purpose and starts nothing.
    expect(risk.calls).toHaveLength(1);
    expect(field(next)?.value).toBe('dre_1');
    await later(NEW_PAGE_EVERY_MS);
    focus(next.querySelector('input')!);
    await later(0);
    expect(risk.calls).toHaveLength(2);
    expect(field(next)?.value).toBe('dre_2');
    expect(device.requestId).toBe('dre_2');
    expect(device.page).toBe('/app/reset/:token');
    submit(next);
    expect(field(next)?.value).toBe('dre_2');
    // Back on the first route: its own line again.
    window.history.pushState({}, '', '/shop/login');
    expect(device.requestId).toBe('dre_1');
  });

  test('20 labelled forms within 5 seconds: one new identification, every form sent with a value', async () => {
    const labels = Array.from({ length: 20 }, (_, i) => `page-${String.fromCharCode(97 + i)}`);
    document.body.innerHTML = labels.map((l) => `<form data-touchque-page="${l}"><input></form>`).join('');
    const risk = pageRisk();
    device = installDeviceRiskTag({ siteKey: SITE_KEY }, { deviceRisk: risk, pointer: null, now: () => clock });
    await device.ready;
    for (const form of document.querySelectorAll('form')) {
      focus(form.querySelector('input')!);
      submit(form);
      expect(field(form)?.value).toMatch(/^dre_\d+$/);
      await later(200);
    }
    await later(AFTER_SUBMIT_MS);
    // The load line and page-a's own line (the load does not use up the 5 seconds). page-a's value came after
    // its submit, unused: no refresh after the submit.
    expect(risk.calls.map((c) => c.page ?? null)).toEqual([null, 'page-a']);
  });

  test(`20 labelled forms focused 6 seconds apart: one call each, but at most ${MAX_PAGE_SLOTS} lines kept and one live timer`, async () => {
    const labels = Array.from({ length: 20 }, (_, i) => `page-${String.fromCharCode(97 + i)}`);
    document.body.innerHTML = labels.map((l) => `<form data-touchque-page="${l}"><input></form>`).join('');
    const risk = pageRisk();
    device = installDeviceRiskTag({ siteKey: SITE_KEY }, { deviceRisk: risk, pointer: null, now: () => clock });
    await device.ready;
    for (const form of document.querySelectorAll('form')) {
      focus(form.querySelector('input')!);
      await later(NEW_PAGE_EVERY_MS + 1000);
    }
    // The 4-page cap bounds lines and timers, not calls: each new page past the 5 seconds is one call.
    expect(risk.calls).toHaveLength(21);
    const own = new Map<string, string>();
    risk.calls.forEach((c, i) => { if (c.page) own.set(c.page, `dre_${i + 1}`); });
    const answering = labels.filter((l) => device!.value(undefined, l) === own.get(l));
    expect(answering).toEqual(labels.slice(-MAX_PAGE_SLOTS));
    expect(vi.getTimerCount()).toBeLessThanOrEqual(1);
  });

  test(`at most ${MAX_PAGE_SLOTS} pages per purpose; only the newest one is refreshed`, async () => {
    const labels = ['page-a', 'page-b', 'page-c', 'page-d', 'page-e'];
    document.body.innerHTML = labels.map((l) => `<form id="${l}" data-touchque-page="${l}"><input></form>`).join('');
    const risk = pageRisk();
    device = installDeviceRiskTag({ siteKey: SITE_KEY }, { deviceRisk: risk, pointer: null, now: () => clock });
    await device.ready; // the page's own line (/shop/login)
    for (const l of labels) {
      await later(NEW_PAGE_EVERY_MS);
      focus(document.getElementById(l)!.querySelector('input')!);
      await later(0);
    }
    expect(risk.calls.map((c) => c.page ?? null)).toEqual([null, ...labels]);
    // Six lines made, four kept: the page's own line and page-a went (least recently used).
    const before = risk.calls.length;
    // Only the newest line (page-e) is refreshed when its 10 minutes are up.
    await later(REFRESH_AFTER_MS);
    expect(risk.calls.slice(before).map((c) => c.page)).toEqual(['page-e']);
    // page-c still has its line: focusing it makes it the newest, and it is refreshed at once (its 10 minutes are up).
    const refreshed = risk.calls.length;
    focus(document.getElementById('page-c')!.querySelector('input')!);
    await later(0);
    expect(risk.calls.slice(refreshed).map((c) => c.page)).toEqual(['page-c']);
    // page-a's line went: its form needs a new one (after the 5 seconds).
    await later(NEW_PAGE_EVERY_MS);
    const n = risk.calls.length;
    focus(document.getElementById('page-a')!.querySelector('input')!);
    await later(0);
    expect(risk.calls.slice(n).map((c) => c.page)).toEqual(['page-a']);
    // From then on only page-a (the newest) is refreshed.
    const m = risk.calls.length;
    await later(REFRESH_AFTER_MS);
    expect(risk.calls.slice(m).map((c) => c.page)).toEqual(['page-a']);
  });

  test('submit: the newest value of its purpose when its page has none yet, and its own line for the next attempt', async () => {
    document.body.innerHTML = '<form id="plain"><input></form>'
      + '<form id="checkout" data-touchque-page="checkout-login"><input></form><form id="gift" data-touchque-page="gift-login"><input></form>';
    const risk = pageRisk();
    device = installDeviceRiskTag({ siteKey: SITE_KEY }, { deviceRisk: risk, pointer: null, now: () => clock });
    await device.ready;
    expect(risk.pages).toEqual(['/shop/login']); // forms with different labels: the page's own path
    const form = document.getElementById('checkout')!;
    // No line of its own yet: the newest value of sign_in; its own line starts for the next attempt
    // (the load line does not use up the 5 seconds).
    submit(form);
    expect(field(form)?.value).toBe('dre_1');
    await later(AFTER_SUBMIT_MS);
    expect(risk.calls).toHaveLength(2);
    expect(risk.calls[1]).toMatchObject({ page: 'checkout-login' });
    expect(field(form)?.value).toBe('dre_2');
    submit(form);
    expect(field(form)?.value).toBe('dre_2');
    await later(AFTER_SUBMIT_MS);
    expect(risk.calls).toHaveLength(3); // its own refresh after the submit
    // Within the 5 seconds of checkout-login's line: gift-login gets the newest value and no line.
    const gift = document.getElementById('gift')!;
    submit(gift);
    expect(field(gift)?.value).toBe('dre_3');
    await later(AFTER_SUBMIT_MS);
    expect(risk.calls).toHaveLength(3);
  });

  test('a page whose forms share one label: the first identification carries it, a submit at 1.2 s sends it (no path line)', async () => {
    window.history.pushState({}, '', '/checkout/start');
    document.body.innerHTML = '<form id="checkout" data-touchque-page="checkout-login"><input></form>'
      + '<form data-touchque-purpose="sign_up"><input></form>';
    const risk = pageRisk();
    device = installDeviceRiskTag({ siteKey: SITE_KEY }, { deviceRisk: risk, pointer: null, now: () => clock });
    await device.ready;
    expect(risk.calls[0]).toMatchObject({ purpose: 'sign_in', page: 'checkout-login', pagePath: false });
    expect(device.page).toBe('checkout-login');
    await later(1214);
    const form = document.getElementById('checkout')!;
    focus(form.querySelector('input')!);
    submit(form);
    expect(field(form)?.value).toBe('dre_1');
    await later(AFTER_SUBMIT_MS);
    const signIn = risk.calls.map((c, i) => [c.purpose, risk.pages[i]]).filter(([p]) => p === 'sign_in');
    // No sign-in identification under the path (the sign_up form, unlabelled, has its own path line).
    expect(signIn).toEqual([['sign_in', 'checkout-login'], ['sign_in', 'checkout-login']]);
  });

  test('a plain form and a labelled one: the labelled form focused within 1 s starts its own line at once', async () => {
    document.body.innerHTML = '<form id="plain"><input></form><form id="checkout" data-touchque-page="checkout-login"><input></form>';
    const risk = pageRisk();
    device = installDeviceRiskTag({ siteKey: SITE_KEY }, { deviceRisk: risk, pointer: null, now: () => clock });
    await device.ready;
    await later(800);
    const form = document.getElementById('checkout')!;
    focus(form.querySelector('input')!);
    await later(0);
    expect(risk.calls).toHaveLength(2);
    expect(risk.calls[1]).toMatchObject({ page: 'checkout-login', pagePath: false });
    expect(field(form)?.value).toBe('dre_2');
  });

  test('a tag that runs while the document is loading waits for the forms before its first identification', async () => {
    Object.defineProperty(document, 'readyState', { value: 'loading', configurable: true });
    try {
      const risk = pageRisk();
      device = installDeviceRiskTag({ siteKey: SITE_KEY }, { deviceRisk: risk, pointer: null, now: () => clock });
      // The parser reaches the forms after the tag ran.
      document.body.innerHTML = '<form id="checkout" data-touchque-page="checkout-login"><input></form>';
      await later(0);
      expect(risk.calls).toHaveLength(0);
      document.dispatchEvent(new Event('DOMContentLoaded'));
      expect((await device.ready)?.page).toBe('checkout-login');
      await later(0);
      expect(risk.calls).toHaveLength(1);
      expect(field(document.getElementById('checkout')!)?.value).toBe('dre_1');
    } finally {
      delete (document as unknown as { readyState?: unknown }).readyState;
    }
    expect(document.readyState).not.toBe('loading');
  });

  test('a path line is never refreshed on another route: after a submit and a route change it waits for its path', async () => {
    document.body.innerHTML = '<form id="login"><input></form>';
    const risk = pageRisk();
    device = installDeviceRiskTag({ siteKey: SITE_KEY }, { deviceRisk: risk, pointer: null, now: () => clock });
    await device.ready;
    const form = document.getElementById('login')!;
    submit(form);
    window.history.pushState({}, '', '/dashboard/orders');
    await later(AFTER_SUBMIT_MS);
    expect(risk.calls).toHaveLength(1);
    expect(device.page).toBe('/shop/login'); // the line is still the sign-in page's
    // Back on the sign-in page: the refresh it owes goes on the form's focus, with its own path.
    window.history.pushState({}, '', '/shop/login');
    focus(form.querySelector('input')!);
    await later(0);
    expect(risk.pages).toEqual(['/shop/login', '/shop/login']);
    expect(field(form)?.value).toBe('dre_2');
    submit(form);
    expect(field(form)?.value).toBe('dre_2');
  });

  test('the 10-minute refresh on another route waits too; a hidden page view never lands in the sign-in line', async () => {
    document.body.innerHTML = '<form id="login"><input></form>';
    const risk = pageRisk();
    device = installDeviceRiskTag({ siteKey: SITE_KEY }, { deviceRisk: risk, pointer: null, now: () => clock });
    await device.ready;
    window.history.pushState({}, '', '/help/faq');
    await later(REFRESH_AFTER_MS);
    document.dispatchEvent(new Event('visibilitychange'));
    await later(0);
    expect(risk.calls).toHaveLength(1);
    window.history.pushState({}, '', '/shop/login');
    focus(document.querySelector('#login input')!);
    await later(0);
    expect(risk.pages).toEqual(['/shop/login', '/shop/login']);
  });

  test('a failed first identification is tried again when a form is focused or added (at most once per 5 seconds)', async () => {
    const risk = pageRisk('path', 2);
    device = installDeviceRiskTag({ siteKey: SITE_KEY }, { deviceRisk: risk, pointer: null, now: () => clock });
    expect(await device.ready).toBeNull();
    // A form mounted at once: not yet (the failure was just now).
    const first = document.createElement('form');
    first.innerHTML = '<input>';
    document.body.appendChild(first);
    await later(0);
    expect(risk.calls).toHaveLength(1);
    // Mounted after 5 seconds: tried again (fails again).
    await later(NEW_PAGE_EVERY_MS);
    const second = document.createElement('form');
    second.innerHTML = '<input>';
    document.body.appendChild(second);
    await later(0);
    expect(risk.calls).toHaveLength(2);
    // Focused 5 seconds later: tried again, and this time Touchque answers.
    await later(NEW_PAGE_EVERY_MS);
    focus(second.querySelector('input')!);
    await later(0);
    expect(risk.calls).toHaveLength(3);
    expect(field(second)?.value).toBe('dre_3');
    submit(second);
    expect(field(second)?.value).toBe('dre_3');
  });

  test('label_only: the tag stops making path lines; off: one line per purpose, no page at all', async () => {
    document.body.innerHTML = '<form id="plain"><input></form><form id="named" data-touchque-page="checkout-login"><input></form>';
    const labelsOnly = pageRisk('label_only');
    device = installDeviceRiskTag({ siteKey: SITE_KEY }, { deviceRisk: labelsOnly, pointer: null, now: () => clock });
    expect((await device.ready)?.page).toBeNull();
    window.history.pushState({}, '', '/account/other');
    await later(NEW_PAGE_EVERY_MS);
    focus(document.getElementById('plain')!.querySelector('input')!);
    await later(0);
    expect(labelsOnly.calls).toHaveLength(1); // no path line: the plain form shares the page's line
    expect(device.page).toBeNull();
    focus(document.getElementById('named')!.querySelector('input')!);
    await later(0);
    expect(labelsOnly.calls).toHaveLength(2);
    expect(labelsOnly.calls[1]).toMatchObject({ page: 'checkout-login' });
    device.stop();

    const off = pageRisk('off');
    device = installDeviceRiskTag({ siteKey: SITE_KEY, page: 'login' }, { deviceRisk: off, pointer: null, now: () => clock });
    await device.ready;
    await later(NEW_PAGE_EVERY_MS);
    focus(document.getElementById('named')!.querySelector('input')!);
    await later(0);
    expect(off.calls).toHaveLength(1);
    expect(field(document.getElementById('named')!)?.value).toBe(field(document.getElementById('plain')!)?.value);
  });

  test('an invalid label on a form or the tag: one warning without the value, the next level is used', async () => {
    const warn = vi.fn();
    setTouchqueLogger({ warn });
    const bad = 'Ayse Yilmaz 0555 111 22 33';
    document.body.innerHTML = `<form id="f" data-touchque-page="${bad}"><input></form>`;
    const risk = pageRisk();
    device = installDeviceRiskTag({ siteKey: SITE_KEY, page: 'Bad@Tag' }, { deviceRisk: risk, pointer: null, now: () => clock });
    await device.ready;
    await later(NEW_PAGE_EVERY_MS);
    focus(document.querySelector('#f input')!);
    await later(0);
    // Both invalid: the form shares the page's path line.
    expect(risk.calls).toHaveLength(1);
    expect(device.page).toBe('/shop/login');
    const messages = warn.mock.calls.map((c) => String(c[0]));
    expect(messages).toEqual([
      'Touchque: page label ignored (not a valid label, 7 characters)',
      `Touchque: page label ignored (not a valid label, ${bad.length} characters)`,
    ]);
    for (const m of messages) {
      expect(m).not.toContain('Ayse');
      expect(m).not.toContain('0555');
      expect(m).not.toContain('Bad@Tag');
    }
  });
});
