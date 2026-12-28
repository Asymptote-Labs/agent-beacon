import { expect, test } from '@playwright/test';

test('empty and recurring tabs name their own empty list', async ({ page }) => {
  await page.route('**/api/status', (route) => route.fulfill({ json: {} }));
  await page.route('**/api/summary*', (route) => route.fulfill({ json: {} }));
  await page.route('**/api/sessions*', (route) => route.fulfill({ json: { sessions: [] } }));

  await page.goto('/');
  await expect(page.locator('#events')).toContainText('No sessions captured yet.');

  await page.getByRole('button', { name: 'Empty sessions' }).click();
  await expect(page.locator('#events')).toHaveText('No empty sessions.');

  await page.locator('[name="q"]').fill('zzzz-no-such-session');
  await page.locator('[name="q"]').press('Enter');
  await expect(page.locator('#events')).toHaveText('No sessions match this search. Clear filters or broaden the query.');

  await page.locator('[name="q"]').fill('');
  await page.locator('[name="q"]').press('Enter');
  await expect(page.locator('#events')).toHaveText('No empty sessions.');

  await page.getByRole('button', { name: 'Recurring sessions' }).click();
  await expect(page.locator('#events')).toHaveText('No recurring sessions.');

  await page.getByRole('button', { name: 'All sessions' }).click();
  await expect(page.locator('#events')).toContainText('No sessions captured yet.');

  await page.goto('/?session_state=Empty');
  await expect(page.locator('#events')).toHaveText('No empty sessions.');
});
