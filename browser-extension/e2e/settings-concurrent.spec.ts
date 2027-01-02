import { test, expect, seedSettings } from './fixtures.js';

test('rapid popup changes preserve both independently edited settings', async ({ context, extensionId, serviceWorker }) => {
  await seedSettings(serviceWorker, { enabled: false, retention: 'full' });
  const page = await context.newPage();
  await page.goto(`chrome-extension://${extensionId}/popup.html`);
  await expect(page.locator('#endpoint')).toHaveText('http://127.0.0.1:4318/v1/logs');
  await expect(page.locator('#enabled')).not.toBeChecked();
  await expect(page.locator('#retention')).toHaveValue('full');
  await page.evaluate(() => {
    (window as unknown as { refreshes: number }).refreshes = 0;
    chrome.storage.onChanged.addListener((changes, area) => {
      if (area === 'local' && changes.settings) {
        (window as unknown as { refreshes: number }).refreshes += 1;
      }
    });
    const enabled = document.getElementById('enabled') as HTMLInputElement;
    const retention = document.getElementById('retention') as HTMLSelectElement;
    enabled.checked = true;
    enabled.dispatchEvent(new Event('change', { bubbles: true }));
    retention.value = 'metadata';
    retention.dispatchEvent(new Event('change', { bubbles: true }));
  });
  await expect.poll(() => page.evaluate(() => (window as unknown as { refreshes: number }).refreshes)).toBeGreaterThanOrEqual(2);
  await page.reload();
  await expect(page.locator('#endpoint')).toHaveText('http://127.0.0.1:4318/v1/logs');
  await expect(page.locator('#enabled')).toBeChecked();
  await expect(page.locator('#retention')).toHaveValue('metadata');
});

test('saving options in a stale tab preserves unrelated changes and refreshes its form', async ({
  context,
  extensionId,
  serviceWorker,
}) => {
  await seedSettings(serviceWorker, {
    endpoint: 'http://127.0.0.1:4318/v1/logs',
    sites: { claude_web: true, chatgpt_web: true, perplexity_web: true, gemini_web: true, ai_studio_web: true },
  });
  const url = `chrome-extension://${extensionId}/options.html`;
  const siteTab = await context.newPage();
  const endpointTab = await context.newPage();
  await siteTab.goto(url);
  await endpointTab.goto(url);
  await expect(siteTab.locator('#site_gemini_web')).toBeChecked();
  await expect(endpointTab.locator('#site_gemini_web')).toBeChecked();

  await siteTab.locator('#site_gemini_web').uncheck();
  await siteTab.locator('#save').click();
  await expect(siteTab.locator('#saved')).toBeVisible();

  await endpointTab.locator('#endpoint').fill('http://localhost:4319/v1/logs');
  await endpointTab.locator('#save').click();
  await expect(endpointTab.locator('#saved')).toBeVisible();
  const stored = await serviceWorker.evaluate(async () => (await chrome.storage.local.get('settings')).settings);
  expect(stored.endpoint).toBe('http://localhost:4319/v1/logs');
  expect(stored.sites.gemini_web).toBe(false);
  await expect(endpointTab.locator('#site_gemini_web')).not.toBeChecked();

  // The just-loaded value is the new edit baseline, so it can be changed back.
  await endpointTab.locator('#site_gemini_web').check();
  await endpointTab.locator('#save').click();
  await expect
    .poll(() => serviceWorker.evaluate(async () => (await chrome.storage.local.get('settings')).settings.sites.gemini_web))
    .toBe(true);
});
