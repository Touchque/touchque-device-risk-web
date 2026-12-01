# Changelog

All notable changes to this project will be documented in this file. The
format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [3.3.0] — 2026-12-01

### Added
- **Pages.** Each report says which page it comes from: two new keys in the sealed body, right after `aud`, `pg` (the
  page) and `pgs` (`label` or `path`); both or neither, never null or empty. A change in transit breaks the seal.
- **Labels**: a form's `data-touchque-page`, then `identify({ page })` / `collect({ page })` /
  `TouchqueDevice.refresh(purpose, page)` / `TouchqueDevice.value(purpose, page)`, then the script tag's
  `data-page`. A label is lowercase ASCII letters, digits and `_ . / -`, 1 to 48 characters, and can never carry
  what the path cleaning masks (no run of 3 digits, no letter-and-digit token, no UUID or long hex). `isPageLabel`
  and `PAGE_LABEL_PATTERN` are exported.
- **The cleaned path** (`cleanPagePath`, exported): only `location.pathname` is read, never the query string, the
  fragment, the full address, the title or the referrer. Emails become `:email`, numbers of 3 digits or more `:n`,
  UUIDs `:id`, tokens (letters mixed with digits, long hex, JWTs, random mixed case, the part after reset, verify,
  confirm, magic, invite, activate, token, unsubscribe) `:token`; 3 small numbers in a row (a split phone number or
  date) all `:n`; at most 6 parts and 128 characters. Sent only when the workspace's page tracking is `path`:
  `identify()` reads the page mode from Touchque's challenge answer (`pageMode`) before it builds the report, so
  under `label_only` and `off` no path leaves the browser (and under `off` no label either). Without an answer in
  time, labels only. `data-page-path="off"` on the tag (`pagePath: false`) never sends the path. `collect()` sends
  the path only with `pagePath: true`.
- `identify()` reads `location.pathname` once, when it is called (before it waits for the challenge), so a
  single-page app that moves on meanwhile cannot give the identification the next page.
- The identification adds `page`, `pageSource` and `pageMode`; the `touchque:device` event's detail adds `page` and
  `pageSource`; `TouchqueDevice.page` is the page the tag uses now. `PAGE_ATTRIBUTE`, `PAGE_PATH_ATTRIBUTE`,
  `FORM_PAGE_ATTRIBUTE` and the types `DeviceRiskPageMode`, `DeviceRiskPageSource` are exported.
- **Single-page apps**: one identification per (purpose, page). At most 4 pages per purpose per tab (the least
  recently used goes, its timer stopped); only the newest page of each purpose is refreshed after 10 minutes and
  after a submit; a new page's identification starts on its form's focus or submit (a scan alone starts only a
  purpose's first identification, as before), at most one every 5 seconds per purpose. A form sent before its page
  has one carries the newest identification of its purpose. The tag never patches `history` and never listens to
  `popstate`.
- The page's first identification carries the label all forms of the page's purpose share, and it does not count
  toward the 5 seconds, so a labelled form focused or sent right after the load gets its own label (no path line is
  made for a labelled page). A tag that runs while the document is still loading starts it when the parser has
  reached the forms (`DOMContentLoaded`).
- A path's identification is refreshed (after 10 minutes, after a submit) only while the browser is on that path; a
  refresh due on another route waits until the form is used on its path again, so a sign-in never carries the next
  route's page.
- A failed identification is tried again when its form is focused or added (at most once every 5 seconds), as
  3.2.0 did on a form added later. `identify()` and `collect()` with no `window` (a server render) no longer throw:
  no page is sent.
- An invalid label is skipped with one console warning that gives the length, never the value.

### Changed
- **No Referer.** Every call of the tag (the challenge, the report, late evidence) uses
  `referrerPolicy: 'no-referrer'`, so a first-party proxy never receives the page's full address. Late evidence at a
  submit to your own `/_tq/` origin is now a keepalive fetch (with the page's cookies there, as before) instead of a
  beacon, which cannot leave the `Referer` out.
- README: a Pages section; the script tag examples carry `referrerpolicy="no-referrer"`; the nginx example clears
  `Referer` and the Next.js example drops it; "payment pages" removed (Device risk is for sign-in, sign-up,
  password-reset and approval pages), also in the package description.

## [3.2.0] — 2026-11-25

### Added
- **AI agents on the page**, in `s.auto`: the Claude app's browser (`__claudeElementMap` and its three siblings, which
  it adds when it first reads the page) and Claude in Chrome (`[id^="claude-agent-"]`) as `claude_agent`, Perplexity
  Comet (`[id^="pplx-agent"]`) `comet_agent`, Genspark (`#genspark-float-bar`) `genspark_agent`, Browser Use (its
  interaction highlight) `browser_use`, Stagehand (`#__v3_cursor_overlay__`) `stagehand`, Skyvern
  (`GlobalSkyvernFrameIndex`, `<skyvern-control-indicator>`) `skyvern`. `deviceRisk` / `createDeviceRisk` start the
  watchers once per window: the globals are looked up every 250 ms for 10 s, then every second for 15 minutes, and at
  every report; overlays added to `<html>`, `<head>` and `<body>` are seen as they come.
- **Input only software sends**, in `s.auto`: `cdp_input` (a mouse press or drag with no pressure: the DevTools
  protocol sends force 0, a real mouse 0.5; Chromium only), `input_no_focus` (a press, key or input into a page on
  screen that is still not focused 100 ms later), `insert_text_bulk` (text of more than one character in one piece,
  announced by the browser, with no key just before and no IME composing), and from the script tag `scripted_click` (a
  form sent with no press, tap or key from the person since the page loaded; a press into one of the page's frames,
  such as a captcha box or a password manager's menu, counts as the person's). `input_no_focus` and
  `insert_text_bulk` are for desktops only: a phone's keyboard puts whole words and codes in with no key (QuickType,
  the code from Messages, an email suggestion), and a tap moves focus only when the finger lifts. Never a key, a
  character or a position.
- **Late evidence.** An agent reads a page before it acts, so most of this comes after the identification made on
  load. After `identify` succeeds, new codes go to that identification:
  `POST /device-risk/identify { siteKey, requestId, late: { auto } }` (text/plain, codes only, one update per 300 ms
  burst, at most 5 per identification, for 15 minutes). When a form is sent the tag checks once more and sends what is
  new at once (`deviceRisk.flush()`): a beacon to your own `/_tq/` origin; to `api.touchque.com` a keepalive fetch,
  which, like `identify`, sends no cookie. The form field keeps its format.
- Puppeteer is named (`puppeteer`): its `exposeFunction` binding (`puppeteer_*`) and wrapper, its 800x600 viewport with
  the empty brands `setUserAgent` leaves, a `pptr:` evaluate on the stack. Playwright 1.53+, which adds no global by
  default: `__playwright__binding__controller__`, its exact `__pw` names (`__pwClock`, `__pwWebSocketBinding`,
  `__pwWebAuthnBinding`, `__pwSnapshotGlobals`, the recorder's `__pw_recorder*`; never a bare `__pw` prefix, which on
  a sign-in page is often the password), its exposed wrappers, a `UtilityScript` evaluate (code with no URL) on the
  stack, its `x-pw-*` glass pane on `<html>`.
- `headless_chrome` also from the `HeadlessChrome` brand and Chrome's DOM automation globals.
- `pageMarks`, `onPageMarks` and `LATE_EVIDENCE_CODES` are exported.

### Fixed
- `cdp` fires again. Chrome 137+ no longer runs a logged error's own `stack` getter, so the old probe never did. The
  new one asks whether the inspector built a logged error's stack (`Error.prepareStackTrace`) or read its name more
  often than the console alone does. It logs through a fresh blank frame's console at the debug level (hidden by
  default), so the page's Sentry, Datadog or LogRocket wrappers neither swallow nor trigger it, and only while that
  console is the browser's own (an extension's logger in every frame could read the error itself); V8 only,
  everything restored and the frame removed. Checked on Chrome 158: quiet with nothing attached (the name read once
  per log), on under Puppeteer.

### Changed
- `DEVICE_TAG_VERSION` is `3.2.0`. A report can now name more than 10 automation codes: Touchque's server takes 20
  before pages move to 3.2.

## [3.1.0] — 2026-11-25

### Added
- **Touchque's fresh value in every report.** `identify` (and so the script tag) first asks
  `POST /device-risk/identify { siteKey, challenge: true }` for a value Touchque binds to the workspace, the site key
  and the page's network (/24), good for two minutes and once; the report carries it (`ch`) inside what it signs and
  encrypts. Reports can no longer be built ahead of time or asked for on one network and sent from another. Without an
  answer within `timeoutMs` the report goes without one. `DeviceRiskCollectOptions.challenge` passes one to `collect`.
- Every report names the tag's version (`tv`, `REPORT_TAG_VERSION`): Touchque counts a report without a value against it
  only on a workspace whose pages have moved to 3.1, so pages still pinning 3.0 are never flagged.

### Fixed
- `headless_window` only on Chromium browsers (not Brave): an 800x600 frameless Safari or Tor window is not headless Chrome.
- Brave is Brave only when its client-hint brands say so too: a page that just adds `navigator.brave` (Brave's lighter
  matching) is not taken for it.

### Changed
- `DEVICE_TAG_VERSION` is `3.1.0`.

## [3.0.0] — 2026-11-24

First release of `@touchque/device-risk`: Touchque Device Risk is a separate product with its own SDK. Its
versions continue the script tag's line (2.x came with `@touchque/web`, which no longer has Device risk).

### Added
- Everything `@touchque/web` 2.3.0 had for Device risk: `deviceRisk` / `createDeviceRisk` (`identify`,
  `collect`), the script tag (`installDeviceRiskTag`, `touchque-device.global.js`, `dist/device-sri.json`),
  the pointer and input summaries, automation tool marks.
- **Encrypted reports.** `collect` (and so `identify` and the tag) encrypts the report for Touchque:
  `tqe1.<kid>.<epk>.<iv>.<ct>`, ECDH P-256 with Touchque's report key (`REPORT_KEY`, kid `9d8a2f55`),
  HKDF-SHA256 (salt the one-time public key, info `touchque-device-report:v1`), AES-256-GCM with additional
  data `tqe1.<kid>`. Only Touchque opens it; a changed byte makes it unreadable. Without WebCrypto the plain
  report goes. `encrypt: false` gives the plain one. `sealReport` is exported.
- **Traits that cannot all be true** (`consistencyFindings`, in `s.tamper`): `ua_engine_mismatch` (the
  JavaScript engine by the wording of one TypeError: iOS and Safari run JavaScriptCore, Chromium V8, Firefox
  Gecko), `gpu_os_mismatch` (a desktop card on an "Android phone", anything but "Apple GPU" on an "iPhone",
  phone chips on a Mac, Apple/Mali/PowerVR on Windows; Adreno allowed on Windows for Snapdragon),
  `fonts_os_mismatch`, `mobile_desktop_mismatch` (a phone with no touch or a mouse only; an iPhone screen over
  1000 points or under 2x), `ua_platform_mismatch` for an iOS user agent with a Mac platform. In `s.vm`:
  `emulator` (Android Studio, Genymotion, BlueStacks, Nox, LDPlayer, MuMu renderers) and `headless_window`
  (an 800x600 screen with no browser frame: headless Chrome with its automation flag hidden). Checked with
  Puppeteer, Playwright and an Android emulator on 2026-11-24; real Chrome, Firefox and Safari raised nothing.
- **The first-party cookie.** `identify` sends `credentials: 'same-origin'`: through your own `/_tq/` path,
  Touchque's HttpOnly `_tqd` cookie (Path=/_tq, 400 days) goes there and back, and Safari keeps it past its
  7-day limit on script storage. To `api.touchque.com` no cookie is sent.
- `DEVICE_TAG_VERSION` is `3.0.0`.
