import { afterEach, beforeEach, expect, it, vi } from 'vitest';

const api = vi.hoisted(() => ({ get: vi.fn(), set: vi.fn(), alarm: vi.fn() }));
vi.mock('../../src/shared/browser.js', () => ({ ext: {
  storage: { local: { get: api.get, set: api.set } },
  alarms: { create: api.alarm },
} }));
// The persisted shape of a delivery queue item, as delivery.ts stores it.
type StoredItem = { id: string; endpoint: string; envelope: object; attempts: number; nextAttemptAt?: number };
let queue: StoredItem[];
let send: ReturnType<typeof vi.fn>;
beforeEach(() => {
  vi.resetModules();
  vi.useFakeTimers();
  vi.setSystemTime(10_000);
  queue = [{ id: 'turn', endpoint: 'http://127.0.0.1:4318/v1/logs', envelope: {}, attempts: 1, nextAttemptAt: 11_000 }];
  api.get.mockImplementation(async () => ({ delivery_queue: structuredClone(queue) }));
  api.set.mockImplementation(async ({ delivery_queue }: { delivery_queue: StoredItem[] }) => { queue = structuredClone(delivery_queue); });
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
  expect(queue[0].nextAttemptAt).toBe(deadline);
  expect(api.alarm).toHaveBeenLastCalledWith('beacon_flush', { when: queue[0].nextAttemptAt });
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

it('expires a queued batch rather than retrying past its retention window', async () => {
  delete queue[0].nextAttemptAt;
  send.mockResolvedValue(new Response(null, { status: 503, headers: { 'Retry-After': '9999999999999999999999' } }));
  const { flush, MAX_QUEUE_AGE_MS } = await import('../../src/background/delivery.js');
  await flush();
  expect(queue[0].nextAttemptAt).toBe(10_000 + MAX_QUEUE_AGE_MS);
  vi.advanceTimersByTime(MAX_QUEUE_AGE_MS);
  await flush();
  expect(queue).toEqual([]);
  expect(send).toHaveBeenCalledTimes(1);
});
