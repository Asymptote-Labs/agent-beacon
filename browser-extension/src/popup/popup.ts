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
type PopupPatch = Partial<Pick<Settings, 'enabled' | 'retention'>>;
let revision = 0;
let pendingWrites = 0;
// Shown once the settings are read again: the worker's reason for refusing a write, or that no
// reply came, which does not prove nothing was saved.
let saveError: string | null = null;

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

async function refresh(atRevision: number): Promise<void> {
  retry.disabled = true;
  error.textContent = '';

  // Re-read even after a rejected write: a lost reply doesn't prove nothing was saved.
  try {
    const status = (await ext.runtime.sendMessage({ type: 'GET_STATUS' })) as Status | undefined;
    if (atRevision !== revision) return;
    if (!status?.settings) throw new Error('Missing status');
    renderStatus(status);
    retry.hidden = true;
    if (saveError) error.textContent = saveError;
    saveError = null;
  } catch {
    if (atRevision !== revision) return;
    enabled.disabled = true;
    retention.disabled = true;
    enabled.indeterminate = true;
    retention.selectedIndex = -1;
    for (const id of ['endpoint', 'queue', 'active']) $(id).textContent = '…';
    $('managed').hidden = true;
    retry.hidden = false;
    error.textContent = 'Could not load status. Try again.';
  } finally {
    if (atRevision === revision) retry.disabled = false;
  }
}

const unconfirmed = 'Could not confirm the change. Showing the current settings.';

async function save(input: HTMLInputElement | HTMLSelectElement, patch: PopupPatch): Promise<void> {
  if (input.disabled) return;
  // The worker serializes writes. Keep the other setting editable, but wait for
  // all outstanding writes before replacing the user's choices with server state.
  input.disabled = true;
  error.textContent = '';
  revision++;
  pendingWrites++;
  try {
    const reply = (await ext.runtime.sendMessage({ type: 'SET_SETTINGS', patch })) as
      | { settings?: Settings; error?: string }
      | undefined;
    if (reply?.error != null) saveError = `Could not save: ${reply.error}.`;
    else if (!reply?.settings) saveError = unconfirmed;
  } catch {
    saveError = unconfirmed;
  } finally {
    pendingWrites--;
    if (pendingWrites === 0) await refresh(revision);
  }
}

enabled.addEventListener('change', () => void save(enabled, { enabled: enabled.checked }));
retention.addEventListener('change', () => void save(retention, { retention: retention.value as Settings['retention'] }));
retry.addEventListener('click', () => void refresh(revision));

void refresh(revision);
mountPermissionBanner(ext, document);
