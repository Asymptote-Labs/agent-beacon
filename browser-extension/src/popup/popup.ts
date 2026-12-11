// Popup UI: toggle capture, choose retention, show live status.
import { ext } from '../shared/browser.js';
import { mountPermissionBanner } from '../shared/permissions.js';
import type { LockedSetting, Settings } from '../shared/types.js';

interface Status {
  settings: Settings;
  locked?: LockedSetting[];
  managedError?: string;
  queueDepth: number;
  active: number;
}

const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;
const enabled = $<HTMLInputElement>('enabled');
const retention = $<HTMLSelectElement>('retention');
const retry = $<HTMLButtonElement>('retry');
const error = $('status-error');
let busy = false;

function renderStatus(status: Status): void {
  enabled.indeterminate = false;
  enabled.checked = status.settings.enabled;
  retention.value = status.settings.retention;
  $('endpoint').textContent = status.settings.endpoint;
  $('queue').textContent = String(status.queueDepth);
  $('active').textContent = String(status.active);
  // Policy-controlled values remain visible but cannot be changed.
  const locked = new Set(status.locked ?? []);
  const unreadable = status.managedError != null;
  enabled.disabled = unreadable || locked.has('enabled');
  retention.disabled = unreadable || locked.has('retention');
  $('managed').textContent = unreadable
    ? "Your organization's settings could not be read, so capture is paused."
    : 'Some settings are managed by your organization.';
  $('managed').hidden = !unreadable && locked.size === 0;
}

async function update(patch?: Partial<Pick<Settings, 'enabled' | 'retention'>>): Promise<void> {
  if (busy) return;
  busy = true;
  enabled.disabled = true;
  retention.disabled = true;
  retry.disabled = true;
  error.textContent = '';

  let changeUnconfirmed = false;
  if (patch) {
    try {
      const reply = (await ext.runtime.sendMessage({ type: 'SET_SETTINGS', patch })) as
        | { settings?: Settings; error?: string }
        | undefined;
      changeUnconfirmed = !reply?.settings || reply.error != null;
    } catch {
      changeUnconfirmed = true;
    }
  }

  // Ask for the current state even if the write failed: an interrupted response
  // is not proof that the change was never applied.
  try {
    const status = (await ext.runtime.sendMessage({ type: 'GET_STATUS' })) as Status | undefined;
    if (!status?.settings) throw new Error('Missing status');
    renderStatus(status);
    retry.hidden = true;
    if (changeUnconfirmed) error.textContent = 'Could not confirm the change. Showing the current settings.';
  } catch {
    enabled.indeterminate = true;
    retention.selectedIndex = -1;
    for (const id of ['endpoint', 'queue', 'active']) $(id).textContent = '…';
    $('managed').hidden = true;
    retry.hidden = false;
    error.textContent = 'Could not load status. Try again.';
  } finally {
    busy = false;
    retry.disabled = false;
  }
}

enabled.addEventListener('change', () => void update({ enabled: enabled.checked }));
retention.addEventListener('change', () => void update({ retention: retention.value as Settings['retention'] }));
retry.addEventListener('click', () => void update());

void update();
mountPermissionBanner(ext, document);
