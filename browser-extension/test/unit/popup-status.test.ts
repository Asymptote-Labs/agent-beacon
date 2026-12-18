import { readFileSync } from 'node:fs';
import { setImmediate } from 'node:timers/promises';
import { afterEach, describe, expect, it, vi } from 'vitest';

const markup = readFileSync(new URL('../../src/popup/popup.html', import.meta.url), 'utf8');

class PopupElement {
  checked = false;
  disabled = false;
  hidden = false;
  indeterminate = false;
  selectedIndex = 0;
  textContent = '';
  value = '';
  dataset = {};
  private listeners = new Map<string, (event: { target: PopupElement }) => void>();

  addEventListener(event: string, listener: (event: { target: PopupElement }) => void): void {
    this.listeners.set(event, listener);
  }

  fire(event: string): void {
    this.listeners.get(event)?.({ target: this });
  }
}

type Failure = 'load' | 'save' | 'refresh' | 'concurrent' | 'locked';

async function openPopup(failure: Failure) {
  const elements = new Map<string, PopupElement>();
  for (const match of markup.matchAll(/<[^>]+\bid="([^"]+)"([^>]*)>/g)) {
    const [, id, attributes] = match;
    const element = new PopupElement();
    element.disabled = /\bdisabled\b/.test(attributes);
    element.hidden = /\bhidden\b/.test(attributes);
    elements.set(id, element);
  }

  let reads = 0;
  let enabled = true;
  let retention = 'redacted';
  let releaseFirstSave = () => {};
  const firstSave = new Promise<void>((resolve) => { releaseFirstSave = resolve; });
  const settings = () => ({ enabled, retention, endpoint: 'http://127.0.0.1:4318/v1/logs' });
  const sendMessage = vi.fn(async (message: { type: string; patch?: { enabled?: boolean; retention?: string } }) => {
    if (message.type === 'GET_STATUS') {
      reads++;
      if ((failure === 'load' && reads === 1) || (failure === 'refresh' && reads === 2)) {
        throw new Error('Background unavailable');
      }
      return { settings: settings(), queueDepth: 8, active: 1 };
    }
    if (failure === 'save') throw new Error('Save rejected');
    if (failure === 'locked') {
      return { error: 'enabled is set by your organization and cannot be changed here', settings: settings() };
    }
    if (failure === 'concurrent' && message.patch?.enabled !== undefined) await firstSave;
    enabled = message.patch?.enabled ?? enabled;
    retention = message.patch?.retention ?? retention;
    return { settings: settings() };
  });
  vi.stubGlobal('chrome', {
    runtime: { id: 'popup-unit-test', sendMessage, getManifest: () => ({}) },
    permissions: {},
  });
  vi.stubGlobal('document', { getElementById: (id: string) => elements.get(id) ?? null });
  await import('../../src/popup/popup.js');
  await setImmediate();
  return {
    capture: elements.get('enabled')!,
    retention: elements.get('retention')!,
    queue: elements.get('queue')!,
    error: elements.get('status-error'),
    retry: elements.get('retry'),
    sendMessage,
    releaseFirstSave,
  };
}

afterEach(() => {
  vi.unstubAllGlobals();
  vi.resetModules();
});

describe('browser popup status', () => {
  it('keeps settings disabled until an unsuccessful initial load is retried', async () => {
    const { capture, retention, queue, error, retry } = await openPopup('load');
    expect(capture.disabled).toBe(true);
    expect(retention.disabled).toBe(true);
    expect(error?.textContent).toContain('Could not load status');
    expect(retry?.hidden).toBe(false);
    retry?.fire('click');
    await setImmediate();
    expect(capture.disabled).toBe(false);
    expect(capture.checked).toBe(true);
    expect(queue.textContent).toBe('8');
    expect(error?.textContent).toBe('');
    expect(retry?.hidden).toBe(true);
  });

  it('re-reads the current value after a rejected save', async () => {
    const { capture, error, sendMessage } = await openPopup('save');
    expect(capture.checked).toBe(true);
    capture.checked = false;
    capture.fire('change');
    await setImmediate();
    expect(capture.checked).toBe(true);
    expect(capture.disabled).toBe(false);
    expect(error?.textContent).toContain('Could not confirm the change');
    expect(sendMessage.mock.calls.map(([message]) => message.type)).toEqual([
      'GET_STATUS', 'SET_SETTINGS', 'GET_STATUS',
    ]);
  });

  it('accepts an independent edit while a write is pending and refreshes after both finish', async () => {
    const { capture, retention, sendMessage, releaseFirstSave } = await openPopup('concurrent');
    capture.checked = false;
    capture.fire('change');
    expect(capture.disabled).toBe(true);
    expect(retention.disabled).toBe(false);

    retention.value = 'metadata';
    retention.fire('change');
    await setImmediate();
    expect(sendMessage.mock.calls.map(([message]) => message)).toEqual([
      { type: 'GET_STATUS' },
      { type: 'SET_SETTINGS', patch: { enabled: false } },
      { type: 'SET_SETTINGS', patch: { retention: 'metadata' } },
    ]);
    expect(capture.checked).toBe(false);
    expect(retention.value).toBe('metadata');

    releaseFirstSave();
    await setImmediate();
    expect(sendMessage).toHaveBeenLastCalledWith({ type: 'GET_STATUS' });
    expect(capture.checked).toBe(false);
    expect(retention.value).toBe('metadata');
    expect(capture.disabled).toBe(false);
    expect(retention.disabled).toBe(false);
  });

  it('clears stale readings if refreshing after a successful write fails', async () => {
    const { capture, queue, error, retry } = await openPopup('refresh');
    expect(queue.textContent).toBe('8');
    capture.checked = false;
    capture.fire('change');
    await setImmediate();
    expect(queue.textContent).toBe('…');
    expect(capture.disabled).toBe(true);
    expect(error?.textContent).toContain('Could not load status');
    retry?.fire('click');
    await setImmediate();
    expect(capture.disabled).toBe(false);
    expect(capture.checked).toBe(false);
  });

  it('says why the worker refused a write instead of that it could not be confirmed', async () => {
    const { capture, error } = await openPopup('locked');
    capture.checked = false;
    capture.fire('change');
    await setImmediate();
    expect(capture.checked).toBe(true);
    expect(error?.textContent).toBe('Could not save: enabled is set by your organization and cannot be changed here.');
  });
});
