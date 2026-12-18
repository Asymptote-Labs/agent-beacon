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

test('overview uses the selected period for counts, refreshes and review links', async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 700 });
  const requests: URL[] = [];
  page.on('request', r => { if (r.url().includes('/api/summary')) requests.push(new URL(r.url())); });
  await page.goto('/overview.html?range=7d');
  await expect(page.locator('[data-period="7d"]')).toHaveAttribute('aria-pressed', 'true');
  await expect(page.locator('#cards button')).toHaveCount(6);
  const daysAgo = (url: URL) => (Date.now() - Date.parse(url.searchParams.get('since')!)) / 86400000;
  expect(daysAgo(requests[0])).toBeCloseTo(7, 2);
  await page.locator('[data-period="24h"]').click();
  await expect(page.locator('#overview-content')).toBeVisible();
  expect(daysAgo(requests.at(-1)!)).toBeCloseTo(1, 2);
  await page.reload();
  await expect(page.locator('[data-period="24h"]')).toHaveAttribute('aria-pressed', 'true');
  await expect(page.locator('[data-period="all"]')).toBeInViewport();
  await fits(page);
  const request = page.waitForRequest(r => r.url().includes('/api/sessions'));
  await page.getByRole('button', { name: /Sessions with review events/ }).click();
  const url = new URL((await request).url());
  expect(url.searchParams.get('review')).toBe('true');
  expect(url.searchParams.get('session_state')).toBe('');
  expect(daysAgo(url)).toBeCloseTo(1, 2);
  await expect(page.locator('#range-filter')).toHaveValue('24h');
});

test('overview handles errors and empty periods without presenting stale totals', async ({ page }) => {
  let fail = true;
  await page.route('**/api/summary?*', route => fail
    ? route.fulfill({ status: 500, json: { error: 'Read failed' } })
    : route.fulfill({ json: { total_events: 0 } }));
  await page.goto('/overview.html');
  await expect(page.locator('#overview-content')).toBeVisible();
  await page.locator('[data-period="30d"]').click();
  await expect(page.getByRole('status')).toContainText('Read failed');
  await expect(page.locator('#overview-content')).toBeHidden();
  fail = false;
  await page.getByRole('button', { name: 'Retry' }).click();
  await expect(page.getByRole('status')).toContainText('No activity in this period');
  await page.locator('[data-period="all"]').click();
  await expect(page.locator('#overview-content')).toBeVisible();
});

test('rules filter together, support direct links and preserve expansion on poll', async ({ page }) => {
  const rules = [
    { id: 'secret.example', title: 'Hidden credential', severity: 'high', status: 'stable', posture: 'detect',
      source: 'baseline', description: 'A token in a command', taxonomy: { beacon_category: 'credential-access' } },
    { id: 'curl-pipe-to-shell', title: 'Custom <rule>', severity: 'medium', status: 'experimental', posture: 'enforce-capable',
      source: 'store', reason: 'Custom event', taxonomy: { beacon_category: 'risky-command' } },
  ];
  await page.clock.install();
  await page.setViewportSize({ width: 320, height: 720 });
  await page.route('**/api/detections', route => route.fulfill({ json: { rules, skipped: ['file'] } }));
  await page.goto('/detections.html?q=missing#rule-secret.example');
  const first = page.locator('[id="rule-secret.example"]');
  await expect(first).toHaveAttribute('open', '');
  await expect(first).toContainText('Monitor only');
  await expect(page.locator('.rule-warning')).toContainText('newer Beacon');
  await page.locator('[name=q]').fill('custom');
  await page.locator('[name=severity]').selectOption('medium');
  await page.locator('[name=status]').selectOption('experimental');
  await page.locator('[name=category]').selectOption('risky-command');
  await expect(page.locator('.rule-row:visible')).toHaveCount(1);
  await page.reload();
  const second = page.locator('#rule-curl-pipe-to-shell');
  await second.locator('summary').first().click();
  await expect(second).toContainText('Custom <rule>');
  await expect(second).toContainText('Custom event');
  await expect(second).toContainText('Enforcement eligible');
  await expect(second).not.toContainText('downloads content');
  await fits(page);
  const polled = page.waitForResponse('**/api/detections');
  await page.clock.fastForward(16000);
  await polled;
  await expect(second).toHaveAttribute('open', '');
  await page.locator('[name=severity]').selectOption('high');
  await expect(page.locator('#rule-empty')).toBeVisible();
  await page.getByRole('button', { name: 'Clear filters' }).click();
  await expect(page.locator('.rule-row:visible')).toHaveCount(2);
  await expect(page).toHaveURL(/detections\.html$/);
});

test('an expired self-hosted session offers sign-in back to the selected view', async ({ page }) => {
  await page.route('**/api/detections', route => route.fulfill({ status: 302, headers: { location: '/login' } }));
  await page.route('**/login', route => route.fulfill({ contentType: 'text/html', body: '<h1>Sign in</h1>' }));
  await page.goto('/detections.html?severity=high#rule-example');
  const signIn = page.getByRole('link', { name: 'Sign in to continue' });
  await expect(signIn).toBeVisible();
  expect(new URL(await signIn.evaluate((a: HTMLAnchorElement) => a.href)).searchParams.get('next'))
    .toBe('/detections.html?severity=high#rule-example');
  await expect(page.locator('#detections-meta')).toContainText('Sign in');
});
