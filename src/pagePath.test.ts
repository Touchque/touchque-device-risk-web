import { describe, test, expect, vi, afterEach } from 'vitest';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import {
  PAGE_LABEL_PATTERN, isPageLabel, cleanPagePath, serverPagePath, resolvePage, validLabel, warnBadLabel,
  type DeviceRiskPageMode,
} from './pagePath';
import { setTouchqueLogger } from './log';

// The shared vectors of the Device risk pages contract (2026-12-01), a byte copy of the notes file.
// fixtures/ at the root of this repository (the tests run from its folder).
const VECTORS_FILE = resolve(__dirname, '../fixtures/device-risk-page-vectors.json');
const VECTORS_SHA256 = 'd7bd9623ec1c1d71f10d2db848c6704d7e71ad4d2d1ae9b9b1f14725b8b2e3ce';
const raw = readFileSync(VECTORS_FILE);

interface Vectors {
  version: number;
  constants: Record<string, unknown>;
  cleanPath: Array<{ name: string; input: string; expected: string }>;
  cleanPathNonString: Array<{ name: string; input: unknown; expected: null }>;
  serverPath: Array<{ name: string; input: string; expected: string | null }>;
  label: Array<{ input: string; valid: boolean }>;
  resolvePage: Array<{
    name: string;
    input: { form?: string; explicit?: string; script?: string; pathname?: string; pageMode: DeviceRiskPageMode | null; pagePath?: boolean };
    expected: { pg: string | null; pgs: 'label' | 'path' | null };
  }>;
  idempotence: string;
}
const vectors = JSON.parse(raw.toString('utf8')) as Vectors;

afterEach(() => setTouchqueLogger(null));

describe('the shared page vectors', () => {
  test('are the contract\'s file, byte for byte', () => {
    expect(createHash('sha256').update(raw).digest('hex')).toBe(VECTORS_SHA256);
    expect(vectors.version).toBe(2);
    expect(vectors.cleanPath).toHaveLength(96);
    expect(vectors.label).toHaveLength(40);
    expect(vectors.resolvePage).toHaveLength(11);
  });

  test('the label pattern is the contract\'s', () => {
    expect(PAGE_LABEL_PATTERN.source).toBe('^[a-z0-9][a-z0-9_./-]{0,47}$');
    expect(PAGE_LABEL_PATTERN.flags).toBe('');
  });

  test.each(vectors.cleanPath.map((v) => [v.name, v] as const))('cleanPath: %s', (_name, v) => {
    expect(cleanPagePath(v.input)).toBe(v.expected);
    // The server's second pass never changes what the browser sent.
    expect(serverPagePath(v.expected)).toBe(v.expected);
  });

  test('cleanPath of something that is not a string: no page', () => {
    for (const v of vectors.cleanPathNonString) expect(cleanPagePath(v.input)).toBe(v.expected);
    for (const v of [undefined, 42, {}, ['/a'], true]) expect(cleanPagePath(v)).toBeNull();
  });

  test.each(vectors.serverPath.map((v) => [v.name, v] as const))('serverPath: %s', (_name, v) => {
    expect(serverPagePath(v.input)).toBe(v.expected);
  });

  test.each(vectors.label.map((v) => [v.input, v] as const))('label %j', (_input, v) => {
    expect(isPageLabel(v.input)).toBe(v.valid);
  });

  test('labels that are not strings are not labels', () => {
    for (const v of [null, undefined, 12, {}, ['login']]) expect(isPageLabel(v)).toBe(false);
  });

  test.each(vectors.resolvePage.map((v) => [v.name, v] as const))('resolvePage: %s', (_name, v) => {
    expect(resolvePage(v.input)).toEqual(v.expected);
  });

  test('idempotence: serverPagePath(cleanPagePath(x)) === cleanPagePath(x) over 200,000 random strings', () => {
    // The alphabet the vectors name ("over a B 1 … 9 with 0 failures"); U+XXXX stands for that code point.
    const listed = /over (.+) with 0 failures/.exec(vectors.idempotence)?.[1];
    expect(listed).toBeTruthy();
    const alphabet = listed!.split(' ').map((t) => (/^U\+[0-9A-F]{4,6}$/.test(t) ? String.fromCodePoint(parseInt(t.slice(2), 16)) : t));
    expect(alphabet).toHaveLength(20);
    expect(alphabet).toContain('ㅤ');
    expect(alphabet).toContain('́');
    // A fixed seed (mulberry32): the same 200,000 strings on every run.
    let seed = 0x20261201;
    const rand = () => {
      seed = (seed + 0x6d2b79f5) | 0;
      let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
    const failures: string[] = [];
    for (let i = 0; i < 200_000; i += 1) {
      const n = Math.floor(rand() * 40);
      let x = '';
      for (let j = 0; j < n; j += 1) x += alphabet[Math.floor(rand() * alphabet.length)];
      const once = cleanPagePath(x)!;
      if (serverPagePath(once) !== once && failures.length < 5) failures.push(x);
    }
    expect(failures).toEqual([]);
  }, 60_000);
});

describe('page warnings never repeat the value', () => {
  test('an invalid label: one warning per distinct value, with its length only', () => {
    const warn = vi.fn();
    setTouchqueLogger({ warn });
    const bad = 'Ali.Yilmaz@Example.com';
    expect(validLabel(bad)).toBeNull();
    expect(validLabel(bad)).toBeNull();
    expect(warn).toHaveBeenCalledTimes(1);
    const [message] = warn.mock.calls[0] as [string];
    expect(message).toBe('Touchque: page label ignored (not a valid label, 22 characters)');
    expect(message).not.toContain(bad);
    expect(message.toLowerCase()).not.toContain('yilmaz');
    warnBadLabel(42);
    expect(warn).toHaveBeenLastCalledWith('Touchque: page label ignored (not a string)');
    // A valid label, null and undefined say nothing.
    expect(validLabel('checkout-login')).toBe('checkout-login');
    expect(validLabel(undefined)).toBeNull();
    expect(validLabel(null)).toBeNull();
    expect(warn).toHaveBeenCalledTimes(2);
  });
});
