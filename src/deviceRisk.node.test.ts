// @vitest-environment node
import { describe, test, expect, vi } from 'vitest';
import { createDeviceRisk } from './deviceRisk';

const SITE_KEY = `tqpk_${'a'.repeat(32)}`;

describe('Device risk with no window (a server render, a worker)', () => {
  test('identify() and collect() do not throw a ReferenceError: no page, the requests still go', async () => {
    expect(typeof (globalThis as { window?: unknown }).window).toBe('undefined');
    const fetchMock = vi.fn(async (_url: string, init: RequestInit) => {
      const body = JSON.parse(String(init.body)) as { challenge?: boolean };
      return new Response(JSON.stringify(body.challenge
        ? { challenge: 'ch1.1.x.y', pageMode: 'path' }
        : { visitorId: 'tqv_x', requestId: 'dre_node_0000000000000', confidence: 0.5 }), { status: 200 });
    });
    const risk = createDeviceRisk();
    const id = await risk.identify({ siteKey: SITE_KEY, purpose: 'sign_in', fetch: fetchMock as unknown as typeof fetch, encrypt: false });
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(id).toMatchObject({ requestId: 'dre_node_0000000000000', page: null, pageSource: null });
    await expect(risk.collect({ purpose: 'sign_in', page: 'login', encrypt: false })).resolves.toEqual(expect.any(String));
  });
});
