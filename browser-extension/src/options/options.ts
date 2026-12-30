// Options UI: endpoint override + per-site enable.
import { ext } from '../shared/browser.js';
import { mountPermissionBanner } from '../shared/permissions.js';
import type { LockedSetting, Settings, SiteName } from '../shared/types.js';

const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;
const SITES: readonly SiteName[] = ['claude_web', 'chatgpt_web', 'perplexity_web', 'gemini_web', 'ai_studio_web'];
const siteBox = (site: SiteName) => $(`site_${site}`) as HTMLInputElement;

interface SettingsReply {
  settings?: Settings;
  locked?: LockedSetting[];
  managedError?: string;
  error?: string;
}

// Compare with the last successful load/save, not another tab's settings. Sending a
// full form would overwrite edits made elsewhere since this tab was opened.
let baseline: Settings | undefined;
let locked = new Set<LockedSetting>();
let managedError: string | undefined;
let saving = false;
let savedTimer: ReturnType<typeof setTimeout> | undefined;

function setDisabled(): void {
  const inactive = !baseline || saving || managedError != null;
  const endpoint = $('endpoint') as HTMLInputElement;
  endpoint.disabled = inactive || locked.has('endpoint');
  for (const site of SITES) siteBox(site).disabled = inactive || locked.has(`sites.${site}`);
  ($('save') as HTMLButtonElement).disabled = endpoint.disabled && SITES.every((site) => siteBox(site).disabled);
}

/** Successful replies refresh the form. A rejected save preserves the draft for
 *  unlocked fields, while newly enforced values are reflected immediately. */
function applySettings(reply: SettingsReply, refresh: boolean): void {
  const { settings } = reply;
  if (!settings) return;
  if (refresh) baseline = { ...settings, sites: { ...settings.sites } };
  locked = new Set(reply.locked ?? []);
  managedError = reply.managedError;
  const endpoint = $('endpoint') as HTMLInputElement;
  if (refresh || locked.has('endpoint')) {
    endpoint.value = settings.endpoint;
    if (baseline) baseline.endpoint = settings.endpoint;
  }
  for (const site of SITES) {
    if (refresh || locked.has(`sites.${site}`)) {
      siteBox(site).checked = settings.sites[site] !== false;
      if (baseline) baseline.sites[site] = settings.sites[site];
    }
  }
  $('managed').textContent = managedError != null
    ? "Your organization's settings could not be read, so capture is paused and nothing can be changed."
    : 'Some settings are managed by your organization and cannot be changed here.';
  $('managed').hidden = managedError == null && locked.size === 0;
  setDisabled();
}

function showError(message = ''): void {
  const error = $('error');
  error.textContent = message;
  error.hidden = message === '';
}

async function load(): Promise<void> {
  try {
    const status = (await ext.runtime.sendMessage({ type: 'GET_STATUS' })) as SettingsReply;
    if (!status?.settings) throw new Error('Missing settings');
    applySettings(status, true);
  } catch {
    showError('Could not load settings. Reload this page to try again.');
  }
}

$('save').addEventListener('click', async () => {
  if (!baseline || saving || managedError != null) return;
  const patch: Partial<Settings> = {};
  const endpoint = ($('endpoint') as HTMLInputElement).value.trim();
  if (!locked.has('endpoint') && endpoint !== baseline.endpoint) patch.endpoint = endpoint;
  const sites: Partial<Record<SiteName, boolean>> = {};
  for (const site of SITES) {
    const checked = siteBox(site).checked;
    if (!locked.has(`sites.${site}`) && checked !== (baseline.sites[site] !== false)) sites[site] = checked;
  }
  if (Object.keys(sites).length > 0) patch.sites = sites as Settings['sites'];

  saving = true;
  setDisabled();
  clearTimeout(savedTimer);
  const saved = $('saved');
  saved.hidden = true;
  try {
    const res = (await ext.runtime.sendMessage({ type: 'SET_SETTINGS', patch })) as SettingsReply;
    if (!res?.settings) throw new Error('Missing settings');
    applySettings(res, !res.error);
    showError(res.error);
    if (res.error) return;
    saved.hidden = false;
    savedTimer = setTimeout(() => (saved.hidden = true), 1500);
  } catch {
    showError('Could not save settings. Try again.');
  } finally {
    saving = false;
    setDisabled();
  }
});

setDisabled();
void load();
mountPermissionBanner(ext, document);
