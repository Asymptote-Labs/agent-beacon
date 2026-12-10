import { test, expect, seedSettings } from './fixtures.js';
import { allRecords, flatAttrs, recordByAction, resourceAttrs } from './helpers/otlp-assertions.js';

// StreamGenerate is issued over XHR as well as fetch, so this replay drives the
// real main-world XHR tee against a synthetic length-prefixed fixture.
const CONV = 'c_replay';
const STREAM_PATH =
  '/_/BardChatUi/data/assistant.lamda.BardFrontendService/StreamGenerate';

test.beforeEach(async ({ mockCollector }) => {
  mockCollector.reset();
});

test('captures a Gemini StreamGenerate turn end-to-end into normalized OTLP', async ({
  context,
  serviceWorker,
  replay,
  mockCollector,
}) => {
  replay.setCase({
    site: 'gemini',
    name: 'simple-turn',
    conversationId: CONV,
    prompt: 'What is the capital of France?',
    completionPath: STREAM_PATH,
    requestStyle: 'xhr',
  });
  await seedSettings(serviceWorker, {
    enabled: true,
    retention: 'full',
    endpoint: mockCollector.url,
    sites: { claude_web: true, chatgpt_web: true, perplexity_web: true, gemini_web: true },
  });

  const page = await context.newPage();
  await page.goto('https://gemini.google.com/app');
  const message = page.locator('[data-testid="assistant-message"]');
  await expect(message).toHaveAttribute('data-complete', '1');
  // The page still sees the exact length-prefixed response through its own XHR.
  await expect(message).toContainText(')]}');
  await expect(message).toContainText('Paris.');

  await expect
    .poll(() => recordByAction(mockCollector.received, 'agent.response.completed'), { timeout: 10_000 })
    .toBeTruthy();

  const res = resourceAttrs(mockCollector.received[0]);
  expect(res['beacon.harness.name']).toBe('gemini_web');
  expect(res['gen_ai.provider.name']).toBe('gcp.gemini');
  expect(typeof res['user_agent.name']).toBe('string');
  expect(typeof res['user_agent.version']).toBe('string');

  const prompt = flatAttrs(recordByAction(mockCollector.received, 'prompt.submitted')!.attributes);
  expect(prompt['beacon.prompt.text']).toBe('What is the capital of France?');
  expect(prompt['beacon.session.id']).toBe('c_simple');

  const answer = flatAttrs(recordByAction(mockCollector.received, 'agent.response.completed')!.attributes);
  expect(answer['gen_ai.conversation.id']).toBe('c_simple');
  expect(answer['gen_ai.response.model']).toBe('route-gemini-3-pro');
  expect(JSON.parse(String(answer['gen_ai.output.messages']))).toEqual([
    { role: 'assistant', parts: [{ type: 'text', content: 'Paris.' }] },
  ]);
});

test('a gemini.google.com site switched off records nothing', async ({
  context,
  serviceWorker,
  replay,
  mockCollector,
}) => {
  replay.setCase({
    site: 'gemini',
    name: 'simple-turn',
    conversationId: CONV,
    prompt: 'What is the capital of France?',
    completionPath: STREAM_PATH,
    requestStyle: 'xhr',
  });
  await seedSettings(serviceWorker, {
    enabled: true,
    retention: 'full',
    endpoint: mockCollector.url,
    sites: { claude_web: true, chatgpt_web: true, perplexity_web: true, gemini_web: false },
  });
  const page = await context.newPage();
  await page.goto('https://gemini.google.com/app');
  await expect(page.locator('[data-testid="assistant-message"]')).toHaveAttribute('data-complete', '1');
  await page.waitForTimeout(2_000);
  expect(mockCollector.received).toHaveLength(0);
});

test('records each reply on a long-lived processSession downlink as its own turn', async ({
  context,
  serviceWorker,
  replay,
  mockCollector,
}) => {
  replay.setCase({
    site: 'gemini',
    name: 'channel',
    conversationId: 'channel',
    prompt: 'unused',
    completionPath: '/unused',
    processSession: {
      name: 'process-session-two-replies',
      prompts: ['First question?', 'Second question?'],
    },
  });
  await seedSettings(serviceWorker, {
    enabled: true,
    retention: 'full',
    endpoint: mockCollector.url,
    sites: { claude_web: true, chatgpt_web: true, perplexity_web: true, gemini_web: true },
  });

  const page = await context.newPage();
  await page.goto('https://gemini.google.com/app?conv=channel');
  await expect(page.locator('[data-testid="assistant-message"]')).toHaveAttribute('data-complete', '1');

  const answers = () =>
    allRecords(mockCollector.received)
      .map((r) => flatAttrs(r.attributes))
      .filter((a) => a['beacon.event.action'] === 'agent.response.completed');
  await expect.poll(() => answers().length, { timeout: 10_000 }).toBe(2);
  expect(answers().map((a) => a['gen_ai.response.model'])).toEqual([
    'route-gemini-3-pro',
    'route-gemini-3-pro',
  ]);
  const prompts = allRecords(mockCollector.received)
    .map((r) => flatAttrs(r.attributes))
    .filter((a) => a['beacon.event.action'] === 'prompt.submitted')
    .map((a) => a['beacon.prompt.text']);
  expect(prompts).toEqual(['First question?', 'Second question?']);
});
