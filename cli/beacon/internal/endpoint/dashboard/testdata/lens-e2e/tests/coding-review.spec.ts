import { expect, test, type Page } from '@playwright/test';

const started = '2026-05-13T15:12:00Z';
const session = {
  id: 'review-123', harness: 'codex_cli', repository: 'acme/atlas', model: 'gpt-5',
  original_prompt: 'Can you fix the sign-in redirect and run the tests?', event_count: 17, prompt_count: 2,
  review_count: 1, first_event_at: started, last_event_at: '2026-05-13T15:29:10Z',
};

function speech(kind: string, dialogue: string, message = 'recorded') {
  return { kind, dialogue, event: { timestamp: started, event: { action: kind }, prompt: { id: 'p1' }, message } };
}

function command(command: string, key = '', failed = false) {
  return {
    kind: 'command', needs_review: failed, phase: { call_key: key, outcome: failed ? 'failed' : 'succeeded' },
    event: { timestamp: started, event: { action: 'command.executed' }, command: { command } },
  };
}

const records = [
  speech('user_message', session.original_prompt),
  { kind: 'agent_reasoning', event: { message: 'private reasoning' } },
  { kind: 'agent_message', event: { message: 'Codex assistant message' } },
  { kind: 'token_usage', internal: true, event: { message: 'hidden bookkeeping' } },
  { kind: 'approval', phase: { call_key: 'first' }, event: { event: { action: 'approval.requested' } } },
  { kind: 'tool', phase: { call_key: 'first' }, event: { event: { action: 'tool.invoked' }, tool: { name: 'shell' } } },
  command('npm test', 'first', true),
  command('git diff'),
  command('git diff'),
  speech('agent_message', 'I fixed the **redirect** in `auth.ts`.'),
  speech('agent_message', 'I fixed the **redirect** in `auth.ts`.', 'second capture'),
  speech('user_message', 'What about the profile page?'),
  speech('agent_message', 'The profile page is unchanged. <img src=x onerror=alert(1)>'),
];

async function openReview(page: Page, events: unknown[] = records) {
  await page.route('**/api/**', route => {
    const path = new URL(route.request().url()).pathname;
    const json = path === '/api/sessions' ? { sessions: [session] }
      : path === '/api/session' ? { session, events }
      : path === '/api/status' ? { harness_names: { codex_cli: 'Codex' } } : {};
    return route.fulfill({ json });
  });
  await page.goto('/session.html?id=review-123');
  await expect(page.locator('#work-view')).toBeVisible();
}

test('coding review pairs phases, preserves repeat commands and opens the original event', async ({ page }) => {
  await openReview(page);
  await expect(page.getByRole('tab', { name: 'Conversation' })).toHaveAttribute('aria-selected', 'true');
  await expect(page.locator('.session-events-panel')).toBeHidden();
  await expect(page.locator('.work-turn')).toHaveCount(2);
  const work = page.locator('#work-turns');
  await expect(work).not.toContainText(/private reasoning|Codex assistant message|hidden bookkeeping/);
  await expect(work.locator('.work-reply')).toHaveCount(2);
  await expect(work.locator('.work-reply strong').filter({ hasText: 'redirect' })).toHaveCount(1);
  await expect(work.locator('.work-reply img')).toHaveCount(0);
  const group = work.locator('details');
  await expect(group.locator('summary')).toContainText('3 commands');
  await expect(group.locator('summary')).toContainText('1 to review');
  await expect(group.locator('li')).toHaveCount(0);
  await group.locator('summary').click();
  await expect(group.locator('li')).toHaveCount(3);
  const first = group.locator('li').first();
  await expect(first).toContainText('npm test');
  await expect(first).toContainText('failed');
  await expect(first.getByRole('button')).toHaveCount(3);
  await first.getByText('command.executed').click();
  await expect(page.locator('#event-json')).toContainText('npm test');
  await page.keyboard.press('Escape');
  await expect(first.getByText('command.executed')).toBeFocused();
  await page.getByRole('tab', { name: /All events/ }).click();
  await expect(page).toHaveURL(/view=events/);
  await expect(page.locator('.session-events-panel')).toBeVisible();
  await page.goBack();
  await expect(group.locator('li').first()).toBeVisible();
  await page.reload();
  await expect(page.locator('#work-view')).toBeVisible();
});

test('review and search keep the prompt, reply and relevant actions in context', async ({ page }) => {
  await openReview(page);
  await page.locator('#work-review').click();
  await expect(page.locator('.work-turn')).toHaveCount(1);
  await expect(page.locator('.work-turn li')).toHaveCount(1);
  await expect(page.locator('.work-prompt')).toContainText(session.original_prompt);
  await expect(page.locator('.work-reply')).toContainText('I fixed');
  await page.locator('#work-review').click();
  await page.locator('#work-search').fill('git diff');
  await expect(page.locator('.work-turn li')).toHaveCount(2);
  await page.locator('#work-search').fill('PROFILE');
  await expect(page.locator('.work-turn')).toHaveCount(1);
  await expect(page.locator('.work-turn')).toContainText('profile page');
  await page.locator('#work-search').fill('no matching text');
  await expect(page.locator('#work-results')).toContainText('No matching');
});

test('long conversations are paged, navigable by prompt and stable on a refresh', async ({ page }) => {
  await page.clock.install();
  await page.setViewportSize({ width: 320, height: 700 });
  const prompts = Array.from({ length: 10 }, (_, i) => speech('user_message', `Question ${i + 1}`));
  const reply = speech('agent_message', 'Long reply ' + 'Details\n\n'.repeat(50));
  await openReview(page, [...prompts, reply, ...Array.from({ length: 25 }, () => command('x'.repeat(200)))]);
  await expect(page.locator('#work-pages')).toContainText('Page 1 of 2');
  await page.locator('#work-jump').selectOption('9');
  await expect(page.locator('.work-turn').last()).toBeFocused();
  await expect(page.locator('#work-pages')).toContainText('Page 2 of 2');
  await page.getByRole('button', { name: 'Read more' }).click();
  await page.locator('#work-turns summary').click();
  await expect(page.locator('#work-turns li')).toHaveCount(20);
  await page.getByText('Show 5 more').click();
  await expect(page.locator('#work-turns li')).toHaveCount(25);
  await page.clock.fastForward(16000);
  await expect(page.locator('#work-turns li').last()).toBeVisible();
  await expect(page.getByRole('button', { name: 'Show less' })).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(320);
  await page.locator('#work-pages').getByText('Previous').click();
  await expect(page.locator('.work-prompt').first()).toContainText('Question 1');
});

test('recorded output and file diffs are available inline as text', async ({ page }) => {
  const output = 'failed <img src=x onerror=alert(1)>';
  const diff = '-old\n+fixed';
  await openReview(page, [
    { kind: 'command', event: { command: { command: 'npm test', output } } },
    { kind: 'file', event: { file: { operation: 'write', path: 'auth.ts', diff }, content: { truncated: true } } },
  ]);
  await page.locator('#work-turns > article > details > summary').click();
  await page.getByText('Command output', { exact: true }).click();
  await page.getByText('File diff (truncated)', { exact: true }).click();
  await expect(page.locator('.work-output pre')).toHaveText([output, diff]);
  await expect(page.locator('.work-output img')).toHaveCount(0);
});

test('a session with only actions explains the missing dialogue', async ({ page }) => {
  await openReview(page, [command('go test ./...')]);
  await expect(page.locator('#work-results')).toContainText('No message text');
  await expect(page.locator('.work-prompt')).toHaveCount(0);
  await expect(page.locator('#work-turns summary')).toContainText('go test ./...');
  await expect(page.locator('#work-review')).toBeHidden();
});

test('activity prioritizes the prompt and exposes filters on demand', async ({ page }) => {
  await openReview(page);
  await page.goto('/');
  const row = page.locator('#events tr.row-link');
  await expect(row.locator('.cell-link')).toHaveText(session.original_prompt);
  await expect(row).toContainText('Codex · atlas · gpt-5');
  await expect(row).not.toContainText(session.id);
  await expect(row.locator('.session-risk')).toContainText('1 to review');
  await expect(row.locator('.session-volume')).toContainText('17 events');
  await expect(row.locator('.session-last')).toContainText('17m 10s');
  await expect(page.locator('#more-filters')).toBeHidden();
  expect((await row.boundingBox())!.y).toBeLessThan(250);
  await page.setViewportSize({ width: 320, height: 720 });
  expect((await row.boundingBox())!.y).toBeLessThan(320);
  await page.getByRole('button', { name: 'Filters', exact: true }).click();
  await expect(page.locator('#harness-filter')).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(page.locator('#more-filters')).toBeHidden();
  await page.getByLabel('Session type').selectOption('recurring');
  await expect(page).toHaveURL(/session_state=recurring/);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(320);
});
