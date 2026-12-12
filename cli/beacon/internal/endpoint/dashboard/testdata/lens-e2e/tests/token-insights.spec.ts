import { expect, test } from '@playwright/test';

test('empty token findings distinguish unavailable telemetry from below-threshold usage', async ({ page }) => {
  await page.route('**/api/status', (route) => route.fulfill({ json: {} }));
  await page.route('**/api/tokens?*', (route) => route.fulfill({ json: {
    totals: {}, total_events: 1, events_with_usage: 0, insights: [],
    insight_coverage: [
      { title: 'Low cache reuse', status: 'insufficient_telemetry', detail: 'No input records reported all three cache accounting counters.' },
      { title: 'Context pressure', status: 'not_triggered', detail: 'No usable context sample reached 80% of its window.' },
    ],
  } }));
  await page.goto('/tokens.html');
  const panel = page.getByRole('region', { name: 'Token insights' });
  await expect(panel).toContainText('Low cache reuse: No input records reported');
  await expect(panel).toContainText('Context pressure: No usable context sample reached 80%');
  await expect(panel.getByRole('article')).toHaveCount(0);
});

test('token insights label conditional savings and link to session detail', async ({ page }) => {
  await page.route('**/api/status', (route) => route.fulfill({ json: {} }));
  await page.route('**/api/tokens?*', (route) => route.fulfill({ json: {
    totals: {}, total_events: 2, events_with_usage: 2,
    insights: [
      { title: 'Low cache reuse', harness: 'claude_code', detail: '0% cache reads', recommendation: 'Keep the prefix stable.', impact_usd: 0.054, impact_assumption: 'If uncached tokens were cache hits.', sessions: ['session/one'] },
      { title: 'Context pressure', harness: 'cursor', detail: 'Peak 93.0%; compaction started.', recommendation: 'Split the work at a task boundary.', impact_usd: null, sessions: [] },
    ],
  } }));
  await page.goto('/tokens.html');
  const panel = page.getByRole('region', { name: 'Token insights' });
  const cards = panel.getByRole('article');
  await expect(cards).toHaveCount(2);
  await expect(cards.first()).toContainText('Estimated savings: $0.054000. If uncached tokens were cache hits.');
  await expect(cards.last()).toContainText('compaction started');
  await expect(cards.last()).not.toContainText('Estimated savings');
  await cards.first().getByRole('link').click();
  await expect(page).toHaveURL(/session=session%2Fone/);
});
