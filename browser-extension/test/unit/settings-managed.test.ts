// Settings an administrator fixes through Chrome policy (chrome.storage.managed) win over the
// stored ones, are reported as locked, and are never written back to storage.local.
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { DEFAULT_SETTINGS } from '../../src/shared/types.js';

const local = vi.hoisted(() => ({ get: vi.fn(), set: vi.fn() }));
const managed = vi.hoisted(() => ({ get: vi.fn() }));
vi.mock('../../src/shared/browser.js', () => ({ ext: { storage: { local, managed } } }));

const { getSettingsState, lockedIn, resolveManaged, resolveSettings, saveSettings } = await import('../../src/background/settings.js');

let stored: Record<string, unknown> | undefined;
beforeEach(() => {
  stored = undefined;
  local.get.mockReset().mockImplementation(async () => ({ settings: stored }));
  local.set.mockReset().mockImplementation(async ({ settings }) => {
    stored = settings;
  });
  managed.get.mockReset().mockResolvedValue({});
});

describe('resolveManaged', () => {
  it('locks each policy value that passes the same checks a stored value gets', () => {
    expect(
      resolveManaged({ enabled: true, retention: 'metadata', sites: { chatgpt_web: false } }),
    ).toEqual({
      patch: {
        enabled: true,
        retention: 'metadata',
        sites: { chatgpt_web: false, perplexity_web: false, gemini_web: false, deepseek_web: false },
      },
      locked: ['enabled', 'retention', 'sites.chatgpt_web', 'sites.perplexity_web', 'sites.gemini_web', 'sites.deepseek_web'],
    });
  });

  it('ignores a value that fails, without dropping the others', () => {
    const { patch, locked } = resolveManaged({
      endpoint: 'https://collector.example.com/v1/logs',
      retention: 'everything',
      enabled: false,
      sites: { claude_web: 'yes', other_site: true },
    });
    expect(patch).toEqual({ enabled: false, sites: { perplexity_web: false, gemini_web: false, deepseek_web: false } });
    expect(locked).toEqual(['enabled', 'sites.perplexity_web', 'sites.gemini_web', 'sites.deepseek_web']);
  });

  it('keeps a site added since the policy was written off until the policy names it', () => {
    expect(resolveManaged({ sites: { claude_web: true, chatgpt_web: false } })).toEqual({
      patch: { sites: { claude_web: true, chatgpt_web: false, perplexity_web: false, gemini_web: false, deepseek_web: false } },
      locked: ['sites.claude_web', 'sites.chatgpt_web', 'sites.perplexity_web', 'sites.gemini_web', 'sites.deepseek_web'],
    });
    expect(resolveManaged({ retention: 'redacted' }).patch.sites).toEqual({
      perplexity_web: false,
      gemini_web: false,
      deepseek_web: false,
    });
    expect(resolveManaged({ sites: { perplexity_web: true } })).toEqual({
      patch: { sites: { perplexity_web: true, gemini_web: false, deepseek_web: false } },
      locked: ['sites.perplexity_web', 'sites.gemini_web', 'sites.deepseek_web'],
    });
  });

  it('reads no policy as nothing locked', () => {
    expect(resolveManaged(undefined)).toEqual({ patch: {}, locked: [] });
  });
});

describe('lockedIn', () => {
  const locked = ['retention', 'sites.claude_web'] as const;
  it('names the first locked setting a patch touches', () => {
    expect(lockedIn({ enabled: true, retention: 'full' }, locked)).toBe('retention');
    expect(lockedIn({ sites: { claude_web: true } as never }, locked)).toBe('sites.claude_web');
  });
  it('lets a patch through when it touches only unlocked settings', () => {
    expect(lockedIn({ enabled: false, sites: { chatgpt_web: false } as never }, locked)).toBeUndefined();
  });
});

describe('effective settings', () => {
  it('lays policy values over the stored ones and reports them locked', async () => {
    stored = { ...DEFAULT_SETTINGS, enabled: false, retention: 'redacted' };
    managed.get.mockResolvedValue({ enabled: true, endpoint: 'http://127.0.0.1:4400/v1/logs' });
    const { settings, locked } = await getSettingsState();
    expect(settings).toMatchObject({ enabled: true, retention: 'redacted', endpoint: 'http://127.0.0.1:4400/v1/logs' });
    expect(locked).toEqual(['enabled', 'endpoint', 'sites.perplexity_web', 'sites.gemini_web', 'sites.deepseek_web']);
  });

  it("reads Firefox's no-policy refusal as unmanaged", async () => {
    managed.get.mockRejectedValue(new Error('Managed storage manifest not found'));
    expect(await getSettingsState()).toEqual({ settings: DEFAULT_SETTINGS, locked: [] });
  });

  it('reports any other managed-storage failure instead of reading it as no policy', async () => {
    managed.get.mockRejectedValue(new Error('IO error: LOCK: Resource temporarily unavailable'));
    const state = await getSettingsState();
    expect(state.managedError).toContain('IO error');
    expect(state.locked).toEqual([]);
  });

  it('saves the user choice beside a lock without writing the policy value', async () => {
    managed.get.mockResolvedValue({ retention: 'metadata' });
    const effective = await saveSettings({ enabled: false });
    expect(effective).toMatchObject({ enabled: false, retention: 'metadata' });
    // Removing the policy later must bring back what the user had, not the locked value.
    expect(stored).toMatchObject({ enabled: false, retention: 'full' });
  });
});

describe('sites added by an update', () => {
  // What a 0.2.x install stored: every site that build knew, and nothing of the later ones.
  const before03 = { enabled: true, retention: 'full', endpoint: DEFAULT_SETTINGS.endpoint, sites: { claude_web: true, chatgpt_web: true } };

  it('keeps every site on for a fresh install', () => {
    expect(resolveSettings(undefined)).toEqual(DEFAULT_SETTINGS);
  });

  it('leaves a site the stored settings never offered off, with no policy at all', async () => {
    expect(resolveSettings(before03).sites).toEqual({
      claude_web: true,
      chatgpt_web: true,
      perplexity_web: false,
      gemini_web: false,
      deepseek_web: false,
    });
    // An install from 0.3.x knew Perplexity, so Gemini and DeepSeek are new to it.
    expect(resolveSettings({ ...before03, sites: { ...before03.sites, perplexity_web: true } }).sites).toMatchObject({
      perplexity_web: true,
      gemini_web: false,
      deepseek_web: false,
    });
    stored = before03;
    await saveSettings({}); // what onInstalled runs on an update
    expect(stored).toMatchObject({ sites: { perplexity_web: false, gemini_web: false, deepseek_web: false } });
    expect((await getSettingsState()).settings.sites).toMatchObject({
      perplexity_web: false,
      gemini_web: false,
      deepseek_web: false,
    });
  });

  it('captures a new site once the user turns it on', async () => {
    stored = before03;
    await saveSettings({});
    await saveSettings({ sites: { gemini_web: true } as never });
    expect((await getSettingsState()).settings.sites).toMatchObject({ perplexity_web: false, gemini_web: true });
  });
});
