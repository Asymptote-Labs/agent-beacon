import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { expect, test, type BrowserContext, type Page } from '@playwright/test';

// The conversation and meeting views render what /api/session-conversation returns: the trace
// summary and the messages asymptoteobserve.TraceMessages derives. The golden cases in
// pkg/asymptoteobserve/testdata/tracemessages are that derivation's contract (Go tests hold the
// server to them), so these tests answer the route with exactly those messages.
type Case = { meeting: unknown; messages: unknown[]; events: unknown[] };
const cases = resolve(__dirname, '../../../../../../../../pkg/asymptoteobserve/testdata/tracemessages');
const load = (name: string): Case => JSON.parse(readFileSync(resolve(cases, name), 'utf8'));

// The real server's status names each runtime by its harness registry display name, and the page
// labels a runtime with it.
const harnessNames = { claude_desktop: 'Claude Desktop', chatgpt_web: 'ChatGPT', granola: 'Granola', codex_cli: 'Codex CLI' };

async function fixture(context: BrowserContext, harness: string, version: string, golden: Case | null) {
  const session = { id: 'session-1', harness, event_count: golden ? golden.events.length : 3 };
  await context.route('**/api/**', async (route) => {
    const url = new URL(route.request().url());
    switch (url.pathname) {
      case '/api/session':
        return route.fulfill({ json: { session, events: [] } });
      case '/api/session-conversation':
        if (!golden) return route.fulfill({ status: 404, json: { error: 'unexpected' } });
        return route.fulfill({
          json: {
            trace: {
              harness: { name: harness, version, collection_methods: ['proxy'] },
              model: { primary: 'model-x' },
              title: 'Give me two angles for the launch announcement.',
              started_at: '2026-12-09T18:10:00Z',
              meeting: golden.meeting,
            },
            messages: golden.messages,
            account: 'alex (501)',
            machine: 'example-mac',
          },
        });
      case '/api/lenses':
        return route.fulfill({ json: { lenses: [] } });
      case '/api/status':
        return route.fulfill({ json: { harness_names: harnessNames } });
      default:
        return route.fulfill({ json: {} });
    }
  });
}

async function tabs(page: Page) {
  return page.locator('#lens-tabs .lens-tab span:first-child').allTextContents();
}

test('a chat app opens on its conversation, with All events one tab away', async ({ page, context }) => {
  await fixture(context, 'claude_desktop', '18.57.1', load('chat-claude-desktop.json'));
  await page.goto('/session.html?id=session-1');
  const view = page.locator('#conversation-view');
  await expect(view).toBeVisible();
  expect(await tabs(page)).toEqual(['Conversation', 'All events (7)']);
  await expect(page.locator('#lens-tabs [data-lens="@view"]')).toHaveAttribute('aria-selected', 'true');
  expect(new URL(page.url()).search).toBe('?id=session-1');

  await expect(view.locator('.convo-header h2')).toHaveText('Give me two angles for the launch announcement.');
  await expect(view.locator('.convo-header')).toContainText('2 turns');
  await expect(view.locator('.convo-user')).toHaveCount(2);
  await expect(view.locator('.convo-user').first()).toContainText('Give me two angles for the launch announcement.');
  // Prompts are named for the account the events name, never "You" when they name one.
  await expect(view.locator('.convo-user .convo-byline').first()).toContainText('alex');
  await expect(view.locator('.convo-assistant .convo-byline').first()).toContainText('Claude');
  // Reasoning and tool calls are one step each on the rail above the answer.
  const steps = view.locator('.convo-turn').first().locator('.convo-step');
  await expect(steps).toHaveCount(3);
  await expect(steps.nth(0)).toContainText('Thought');
  await expect(steps.nth(0).locator('details')).not.toHaveAttribute('open', '');
  await expect(steps.nth(1)).toContainText('Searched the web');
  await expect(steps.nth(1)).toContainText('AI observability launch announcement December 2026');
  await expect(steps.nth(2).locator('.convo-step-title')).toHaveText('Search');
  await expect(steps.nth(2).locator('.convo-step-source')).toHaveText('Google Drive');
  await expect(steps.nth(2)).toContainText('Q1 launch messaging');
  await steps.nth(2).locator('summary').click();
  await expect(steps.nth(2).locator('details')).toHaveAttribute('open', '');
  await expect(view.locator('.convo-side-app')).toContainText('Claude Desktop');
  await expect(view.locator('.convo-side-app')).toContainText('18.57.1');
  await expect(view.locator('.convo-side')).toContainText('alex (501)');
  await expect(view.locator('.convo-tools-used')).toContainText('Search · Google Drive');
  await page.screenshot({ path: test.info().outputPath('chat.png'), fullPage: true });

  // All events is the full session page, as for a coding agent.
  await page.locator('#lens-tabs [data-lens=""]').click();
  await expect(view).toBeHidden();
  await expect(page.locator('.session-events-panel')).toBeVisible();
  expect(new URL(page.url()).searchParams.get('view')).toBe('events');
  await page.goBack();
  await expect(view).toBeVisible();
  await expect(page.locator('.session-events-panel')).toBeHidden();
});

test('ChatGPT shows its web search queries', async ({ page, context }) => {
  await fixture(context, 'chatgpt_web', '', load('chat-chatgpt-web.json'));
  await page.goto('/session.html?id=session-1');
  const view = page.locator('#conversation-view');
  await expect(view.locator('.convo-assistant .convo-byline')).toContainText('ChatGPT');
  await expect(view.locator('.convo-step').filter({ hasText: 'Searched the web' })).toContainText(
    'EU AI Act December 2026 delegated act',
  );
});

test('a meeting app opens on the meeting and the questions asked about it', async ({ page, context }) => {
  await fixture(context, 'granola', '', load('meeting-granola.json'));
  await page.goto('/session.html?id=session-1');
  const view = page.locator('#conversation-view');
  await expect(view).toBeVisible();
  expect(await tabs(page)).toEqual(['Meeting', 'All events (5)']);

  await expect(view.locator('.convo-header h2')).toHaveText('Questions about Weekly planning');
  await expect(view.locator('.convo-header')).toContainText('2 questions');
  const card = view.locator('.meeting-card');
  await expect(card.locator('h3')).toHaveText('Weekly planning');
  await expect(card).toContainText('Tuesday, December 8, 2026 3:05 PM');
  await expect(card.locator('.meeting-people li')).toHaveCount(2);
  await expect(card.locator('.meeting-people li').first()).toContainText('Pat Lee');
  await expect(card.locator('.meeting-people li').first()).toHaveAttribute('title', 'pat@example.com');
  await expect(card.locator('.meeting-avatar').first()).toHaveText('PL');
  await expect(card).toContainText('Transcript and notes are never recorded');

  const questions = view.locator('.meeting-question');
  await expect(questions).toHaveCount(2);
  await expect(questions.nth(0)).toContainText('What did we decide about the launch date?');
  await expect(questions.nth(0)).toContainText('You agreed to launch on January 14, after the security review.');
  await expect(questions.nth(0)).toContainText('alex asked');
  await expect(questions.nth(0).locator('.convo-step')).toHaveCount(1);
  await expect(questions.nth(1)).toContainText('Pat said they would send it by Friday.');
  await expect(view.locator('.convo-side')).toContainText('Questions');
  await page.screenshot({ path: test.info().outputPath('meeting.png'), fullPage: true });
});

test('an answer renders its Markdown, and markup in it stays text', async ({ page, context }) => {
  const answer = [
    'Two **angles** and a [source](https://example.com/a).',
    '',
    '- first <img src=x onerror="window.__xss=1">',
    '- second [bad](javascript:window.__xss=2)',
    '',
    '```',
    '<script>window.__xss=3</script>',
    '```',
    '',
    '221B Baker Street',
    'London',
    '',
    '1. one',
    '',
    '2. two',
    '',
    '3. three',
    '',
    '| Option | Cost |',
    '| --- | --- |',
    '| A | **$1** |',
    '| B <i>x</i> | $2 |',
  ].join('\n');
  const message = (id: string, kind: string, role: string, text: string) => ({
    id,
    kind,
    role,
    order: 1,
    timestamp: '2026-12-09T18:10:00Z',
    text,
    parts: [{ type: 'text', order: 1, content: { text } }],
  });
  await fixture(context, 'claude_desktop', '18.57.1', {
    meeting: null,
    events: [],
    messages: [message('p1', 'prompt', 'user', 'Give me two angles.'), message('a1', 'assistant_text', 'assistant', answer)],
  });
  await page.goto('/session.html?id=session-1');
  const reply = page.locator('#conversation-view .convo-answer');
  await expect(reply.locator('p strong')).toHaveText('angles');
  await expect(reply.locator('a')).toHaveCount(1);
  await expect(reply.locator('a')).toHaveAttribute('href', 'https://example.com/a');
  await expect(reply.locator('ul > li')).toHaveCount(2);
  await expect(reply.locator('ul > li').first()).toContainText('<img src=x onerror="window.__xss=1">');
  // A paragraph keeps its line breaks.
  await expect(reply.locator('p', { hasText: '221B Baker Street' }).locator('br')).toHaveCount(1);
  // Numbered items separated by blank lines are one list.
  await expect(reply.locator('ol')).toHaveCount(1);
  await expect(reply.locator('ol > li')).toHaveText(['one', 'two', 'three']);
  // A table is a table, its cells as escaped as the rest.
  await expect(reply.locator('table th')).toHaveText(['Option', 'Cost']);
  await expect(reply.locator('table td strong')).toHaveText('$1');
  await expect(reply.locator('table td').nth(2)).toContainText('B <i>x</i>');
  await expect(reply.locator('table i')).toHaveCount(0);
  await expect(reply.locator('img')).toHaveCount(0);
  await expect(reply.locator('pre')).toContainText('<script>window.__xss=3</script>');
  expect(await page.evaluate(() => (window as unknown as { __xss?: number }).__xss)).toBeUndefined();
});

test('a refresh keeps the tabs, and the focus on them', async ({ page, context }) => {
  await fixture(context, 'claude_desktop', '18.57.1', load('chat-claude-desktop.json'));
  await page.goto('/session.html?id=session-1');
  const tab = page.locator('#lens-tabs [data-lens="@view"]');
  await expect(page.locator('#conversation-view .convo-user')).toHaveCount(2);
  await tab.focus();
  // The session page refreshes every 15 seconds; run one refresh now.
  await page.evaluate(() => (window as unknown as { loadSessionPage: () => Promise<void> }).loadSessionPage());
  expect(await tab.evaluate((element) => element === document.activeElement)).toBe(true);
});

test('a lens that fails on a chat session leaves the URL on All events', async ({ page, context }) => {
  await fixture(context, 'claude_desktop', '18.57.1', load('chat-claude-desktop.json'));
  // The real server lists the fixture lenses, the thrower among them.
  await context.route('**/api/lenses', (route) => route.continue());
  await page.goto('/session.html?id=session-1&lens=thrower');
  await expect(page.locator('#lens-notice')).toBeVisible();
  await expect(page.locator('.session-events-panel')).toBeVisible();
  const url = new URL(page.url());
  expect(url.searchParams.get('lens')).toBeNull();
  expect(url.searchParams.get('view')).toBe('events');
  await expect(page.locator('#lens-tabs [data-lens=""]')).toHaveAttribute('aria-selected', 'true');
});

test('a coding agent keeps the full session page and asks for no conversation', async ({ page, context }) => {
  await fixture(context, 'codex_cli', '', null);
  const asked: string[] = [];
  page.on('request', (request) => {
    if (new URL(request.url()).pathname === '/api/session-conversation') asked.push(request.url());
  });
  await page.goto('/session.html?id=session-1');
  await expect(page.locator('.session-events-panel')).toBeVisible();
  expect(await tabs(page)).toEqual(['Full session']);
  await expect(page.locator('#conversation-view')).toBeHidden();
  expect(asked).toEqual([]);
});
