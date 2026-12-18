import { expect, test, type Page } from '@playwright/test';

const session = { id: 'session-1', harness: 'codex_cli', original_prompt: 'Review changes', event_count: 81 };
const events = Array.from({ length: 81 }, (_, i) => ({
  event: {
    timestamp: '2026-05-13T01:00:00Z', message: 'step-' + i,
    event: { id: 'event-' + i, action: 'tool.invoked', category: 'tool' },
    severity: i === 80 ? 'high' : 'info',
  },
}));

test.beforeEach(async ({ page }) => {
  await page.route('**/api/**', route => {
    const path = new URL(route.request().url()).pathname;
    const json = path === '/api/sessions' ? { sessions: Array.from({ length: 26 }, (_, i) => ({ ...session, id: 'session-' + i })) }
      : path === '/api/session' ? { session: { ...session, id: 'session-25' }, events }
      : path === '/api/summary' ? {
        active_sessions: 26, total_events: 300, needs_review_sessions: 3, needs_review_events: 10,
        high_severity_events: 7, critical_severity_events: 2, denied_or_blocked_events: 4,
        top_harnesses: [{ name: 'codex_cli', count: 200 }, { name: 'claude_code', count: 100 }],
      } : {};
    return route.fulfill({ json });
  });
});

async function fits(page: Page) {
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
}

test('activity filters and page survive opening a session and searching beyond its first page', async ({ page }) => {
  await page.setViewportSize({ width: 360, height: 740 });
  await page.goto('/?range=7d&session_state=&severity=high');
  await expect(page.locator('#events tr.row-link')).toHaveCount(25);
  await fits(page);
  await page.locator('#session-pages [data-step="1"]').click();
  await expect(page.locator('#events tr.row-link')).toHaveCount(1);
  const listURL = page.url();
  await page.locator('#events a.cell-link').click();
  await expect(page.locator('#events tr')).toHaveCount(40);
  await page.locator('#event-pages [data-step="1"]').click();
  await expect(page.locator('#event-pages')).toContainText('Page 2 of 3');
  await page.locator('#session-event-search').fill('step-80');
  await expect(page.locator('#events tr')).toHaveCount(1);
  await expect(page.locator('#events [data-session-json-index]')).toHaveAttribute('data-session-json-index', '80');
  await expect(page.locator('#event-pages')).toBeHidden();
  const inspect = page.locator('#events [data-session-json-index]');
  await inspect.click();
  await expect(page.locator('#event-json')).toContainText('step-80');
  await page.locator('#close-drawer').click();
  await expect(inspect).toBeFocused();
  await inspect.click();
  await page.keyboard.press('Escape');
  await expect(page.locator('#drawer')).toBeHidden();
  await fits(page);
  await page.locator('.session-back-link').click();
  await expect(page).toHaveURL(listURL);
  await expect(page.locator('#session-pages')).toContainText('Page 2 of 2');
  await expect(page.locator('#range-filter')).toHaveValue('7d');
  await expect(page.locator('[name=severity]')).toHaveValue('high');
});

test('overview renders proportional bars under CSP and links counts to the same filter', async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto('/overview.html');
  await expect(page.locator('#activity-attention')).toContainText(/Sessions with review events\s*3/);
  const bars = page.locator('.stacked-chart-bar');
  await expect(bars).toHaveCount(2);
  const [first, second] = await bars.evaluateAll(nodes => nodes.map(n => n.getBoundingClientRect().height));
  expect(first).toBeGreaterThan(50);
  expect(second).toBeCloseTo(first / 2, 0);
  await page.setViewportSize({ width: 320, height: 700 });
  await fits(page);
  const [wide, narrow] = await bars.evaluateAll(nodes => nodes.map(n => n.getBoundingClientRect().width));
  expect(narrow).toBeCloseTo(wide / 2, 0);
  await page.getByRole('button', { name: 'Open navigation' }).click();
  await expect(page.locator('.nav-toggle')).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(page.locator('.nav-toggle')).toBeHidden();
  await page.locator('#cards button').filter({ hasText: 'High / critical events' }).click();
  await expect(page).toHaveURL(url => url.searchParams.get('severity') === 'high,critical' && url.searchParams.get('range') === 'all');
});

test('the responsive sidebar shares preferences with lens tabs across dashboard launches', async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 800 });
  await page.goto('/');
  await page.evaluate(() => {
    localStorage.setItem('beacon.dashboard.navCollapsed', '1');
    document.cookie = 'beacon_ui=' + encodeURIComponent(JSON.stringify({ lenses: ['activity'] })) + '; Path=/';
  });
  await page.reload();
  const toggle = page.locator('.nav-collapse');
  await expect(toggle).toHaveAttribute('aria-expanded', 'false');
  await expect(page.locator('.theme-toggle')).toHaveCount(1);
  await toggle.click();
  await toggle.click();
  // A fresh port has no local storage, but still receives the host cookie.
  await page.evaluate(() => localStorage.clear());
  await page.goto('/overview.html');
  await expect(page.locator('body')).toHaveClass(/nav-collapsed/);
  await page.setViewportSize({ width: 390, height: 844 });
  await expect(page.locator('body')).not.toHaveClass(/nav-collapsed/);
  await page.setViewportSize({ width: 1280, height: 800 });
  await expect(page.locator('body')).toHaveClass(/nav-collapsed/);
  const cookie = (await page.context().cookies()).find(c => c.name === 'beacon_ui');
  expect(JSON.parse(decodeURIComponent(cookie!.value))).toEqual({ lenses: ['activity'], nav_collapsed: 1 });
});
