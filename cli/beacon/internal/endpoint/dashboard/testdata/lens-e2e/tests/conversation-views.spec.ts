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
  await expect(view.locator('.convo-assistant .convo-who').first()).toContainText('Claude ·');
  const reasoning = view.locator('.convo-reasoning').first();
  await expect(reasoning).not.toHaveAttribute('open', '');
  await expect(reasoning.locator('summary')).toHaveText('Reasoning');
  const toolCards = view.locator('.convo-tool');
  await expect(toolCards).toHaveCount(2);
  await expect(toolCards.nth(0)).toContainText('Web search');
  await expect(toolCards.nth(0)).toContainText('"AI observability launch announcement December 2026"');
  await expect(toolCards.nth(1)).toContainText('Connector · Google Drive');
  await expect(toolCards.nth(1)).toContainText('search "Q1 launch messaging"');
  await expect(view.locator('.convo-side')).toContainText('Claude Desktop 18.57.1');
  await expect(view.locator('.convo-side')).toContainText('alex (501)');
  await expect(view.locator('.convo-tools-used')).toContainText('Connector · Google Drive');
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
  await expect(view.locator('.convo-assistant .convo-who')).toContainText('ChatGPT ·');
  await expect(view.locator('.convo-tool')).toContainText('"EU AI Act December 2026 delegated act"');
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
  await expect(card.locator('.meeting-people li').first()).toContainText('pat@example.com');
  await expect(card.locator('.meeting-avatar').first()).toHaveText('PL');
  await expect(card).toContainText('Transcripts and notes are never recorded');

  const questions = view.locator('.meeting-question');
  await expect(questions).toHaveCount(2);
  await expect(questions.nth(0)).toContainText('What did we decide about the launch date?');
  await expect(questions.nth(0)).toContainText('You agreed to launch on January 14, after the security review.');
  await expect(questions.nth(0).locator('.convo-reasoning')).toHaveCount(1);
  await expect(questions.nth(1)).toContainText('Pat said they would send it by Friday.');
  await expect(view.locator('.convo-side')).toContainText('Questions');
  await page.screenshot({ path: test.info().outputPath('meeting.png'), fullPage: true });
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
