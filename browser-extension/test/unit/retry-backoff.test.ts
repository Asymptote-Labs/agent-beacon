import { afterEach, beforeEach, expect, it, vi } from 'vitest';

const api = vi.hoisted(() => ({ get: vi.fn(), managedGet: vi.fn(), set: vi.fn(), alarm: vi.fn() }));
vi.mock('../../src/shared/browser.js', () => ({ ext: {
  storage: { local: { get: api.get, set: api.set }, managed: { get: api.managedGet } },
  alarms: { create: api.alarm },
} }));
// The persisted shape of a delivery queue item, as delivery.ts stores it.
type StoredItem = { id: string; endpoint: string; envelope: object; attempts: number; nextAttemptAt?: number; queuedAt?: number };
let queue: StoredItem[];
let send: ReturnType<typeof vi.fn>;
beforeEach(() => {
  vi.resetModules();
  vi.useFakeTimers();
  vi.setSystemTime(10_000);
  queue = [{ id: 'turn', endpoint: 'http://127.0.0.1:4318/v1/logs', envelope: {}, attempts: 1, nextAttemptAt: 11_000 }];
  api.get.mockImplementation(async () => ({ delivery_queue: structuredClone(queue) }));
  api.set.mockImplementation(async ({ delivery_queue }: { delivery_queue: StoredItem[] }) => { queue = structuredClone(delivery_queue); });
  api.managedGet.mockReset().mockResolvedValue({});
  api.alarm.mockClear();
  send = vi.fn().mockResolvedValue({ ok: false, status: 503 });
  vi.stubGlobal('fetch', send);
});
afterEach(() => { vi.useRealTimers(); vi.unstubAllGlobals(); });

it('still delivers a legacy queue item without a persisted deadline', async () => {
  delete queue[0].nextAttemptAt;
  send.mockResolvedValue({ ok: true });
  const { flush } = await import('../../src/background/delivery.js');
  await flush();
  expect(send).toHaveBeenCalledTimes(1);
  expect(queue).toEqual([]);
});

it.each([
  [429, '45', 55_000],
  [503, new Date(56_000).toUTCString(), 56_000],
])('honors Retry-After on collector status %i without delaying other endpoints', async (status, header, deadline) => {
  delete queue[0].nextAttemptAt;
  queue.push({ ...queue[0], id: 'same-collector' });
  queue.push({ ...queue[0], id: 'other-collector', endpoint: 'http://localhost:4318/v1/logs' });
  send.mockResolvedValueOnce(new Response(null, { status, headers: { 'Retry-After': header } }));
  send.mockResolvedValue(new Response(null, { status: 200 }));
  const { flush } = await import('../../src/background/delivery.js');

  await flush();
  expect(send.mock.calls.map(([endpoint]) => endpoint)).toEqual([
    'http://127.0.0.1:4318/v1/logs', 'http://localhost:4318/v1/logs',
  ]);
  expect(api.alarm).toHaveBeenLastCalledWith('beacon_flush', { when: deadline });
  vi.advanceTimersByTime(deadline - Date.now() - 1);
  await flush();
  expect(send).toHaveBeenCalledTimes(2);
  vi.advanceTimersByTime(1);
  await flush();
  expect(send).toHaveBeenCalledTimes(4);
  expect(queue).toEqual([]);
});

it.each(['0', '-1', 'not a date', new Date(0).toUTCString()])('keeps exponential backoff for unusable or shorter Retry-After (%s)', async header => {
  delete queue[0].nextAttemptAt;
  send.mockResolvedValue(new Response(null, { status: 429, headers: { 'Retry-After': header } }));
  const { flush } = await import('../../src/background/delivery.js');
  await flush();
  expect(queue[0].nextAttemptAt).toBe(11_000);
});


it.each(['9999999999999999999999', new Date(Date.UTC(2099, 0, 1)).toUTCString()])(
  'caps an excessive Retry-After (%s) without stranding subsequent batches',
  async header => {
    delete queue[0].nextAttemptAt;
    queue.push({ ...queue[0], id: 'later' });
    send.mockResolvedValueOnce(new Response(null, { status: 503, headers: { 'Retry-After': header } }));
    send.mockResolvedValue(new Response(null, { status: 200 }));
    const { flush, MAX_RETRY_DELAY_MS } = await import('../../src/background/delivery.js');
    await flush();
    expect(api.alarm).toHaveBeenLastCalledWith('beacon_flush', { when: Date.now() + MAX_RETRY_DELAY_MS });
    vi.advanceTimersByTime(MAX_RETRY_DELAY_MS - 1);
    await flush();
    expect(send).toHaveBeenCalledTimes(1);
    vi.advanceTimersByTime(1);
    await flush();
    expect(send).toHaveBeenCalledTimes(3);
    expect(queue).toEqual([]);
  },
);

it('keeps a usable retry when the collector deadline lands on the retention boundary', async () => {
  const { flush, MAX_QUEUE_AGE_MS, MAX_RETRY_DELAY_MS } = await import('../../src/background/delivery.js');
  const now = MAX_QUEUE_AGE_MS + 10_000;
  vi.setSystemTime(now);
  queue[0].queuedAt = now - MAX_QUEUE_AGE_MS + MAX_RETRY_DELAY_MS;
  send.mockResolvedValueOnce(new Response(null, { status: 503, headers: { 'Retry-After': '600' } }));
  send.mockResolvedValue(new Response(null, { status: 200 }));
  await flush();
  expect(api.alarm).toHaveBeenLastCalledWith('beacon_flush', { when: now + 1_000 });
  vi.advanceTimersByTime(30_000); // Allow the Chromium alarm floor; still before expiry.
  await flush();
  expect(send).toHaveBeenCalledTimes(2);
  expect(queue).toEqual([]);
});

it('does not extend retention when there is no room for the normal retry', async () => {
  const { flush, MAX_QUEUE_AGE_MS } = await import('../../src/background/delivery.js');
  const now = MAX_QUEUE_AGE_MS + 10_000;
  vi.setSystemTime(now);
  queue[0].queuedAt = now - MAX_QUEUE_AGE_MS + 500;
  send.mockResolvedValue(new Response(null, { status: 503, headers: { 'Retry-After': '120' } }));
  await flush();
  vi.advanceTimersByTime(500);
  await flush();
  expect(queue).toEqual([]);
  expect(send).toHaveBeenCalledTimes(1);
});

it('discards a collector hint when managed policy retargets the queue, but keeps backoff', async () => {
  const { flush } = await import('../../src/background/delivery.js');
  delete queue[0].nextAttemptAt;
  const original = queue[0].endpoint;
  const replacement = 'http://localhost:4400/v1/logs';
  send.mockResolvedValueOnce(new Response(null, { status: 429, headers: { 'Retry-After': '60' } }));
  send.mockResolvedValue(new Response(null, { status: 200 }));
  await flush();

  api.managedGet.mockResolvedValue({ endpoint: replacement });
  vi.advanceTimersByTime(999);
  await flush();
  expect(send).toHaveBeenCalledTimes(1);
  expect(api.alarm).toHaveBeenLastCalledWith('beacon_flush', { when: 11_000 });
  vi.advanceTimersByTime(1);
  await flush();
  expect(send.mock.calls.map(([endpoint]) => endpoint)).toEqual([original, replacement]);
  expect(queue).toEqual([]);
});

it.each(['Tue Dec 15 00:00:45 2026', 'Tuesday, 15-Dec-26 00:00:45 GMT'])(
  'interprets obsolete HTTP date as UTC (%s)',
  async header => {
    const now = Date.UTC(2026, 11, 15);
    vi.setSystemTime(now);
    delete queue[0].nextAttemptAt;
    send.mockResolvedValue(new Response(null, { status: 429, headers: { 'Retry-After': header } }));
    const { flush } = await import('../../src/background/delivery.js');
    await flush();
    expect(api.alarm).toHaveBeenLastCalledWith('beacon_flush', { when: now + 45_000 });
  },
);
