import { expect, test, type Page } from '@playwright/test';

const help = (page: Page) => page.locator('.session-filter-help');

test('the recurring explanation is only on the recurring tab', async ({ page }) => {
  await page.route('**/api/status', (route) => route.fulfill({ json: {} }));
  await page.route('**/api/summary*', (route) => route.fulfill({ json: {} }));
  await page.route('**/api/sessions*', (route) => route.fulfill({ json: { sessions: [] } }));

  await page.goto('/?range=all');
  await expect(help(page)).toBeHidden();

  for (const name of ['All sessions', 'Empty sessions', 'Captured sessions']) {
    await page.getByRole('button', { name }).click();
    await expect(help(page)).toBeHidden();
  }

  await page.getByRole('button', { name: 'Recurring sessions' }).click();
  await expect(help(page)).toBeVisible();
  await expect(help(page)).toContainText('Recurring sessions are repeated executions');

  await page.goto('/?range=all&session_state=recurring');
  await expect(help(page)).toBeVisible();
  await page.goto('/?range=all&session_state=empty');
  await expect(help(page)).toBeHidden();
});
