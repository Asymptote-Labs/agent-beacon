import { test, expect, seedSettings } from './fixtures.js';
import { allRecords, flatAttrs, recordByAction, resourceAttrs } from './helpers/otlp-assertions.js';

const CHAT_PATH = '/api/chat';
const THREAD = '00000000-0000-4000-8000-000000000010';

test.beforeEach(async ({ mockCollector }) => {
  mockCollector.reset();
});

test('captures a chat.mistral.ai turn end-to-end into normalized OTLP', async ({
  context,
  serviceWorker,
  replay,
  mockCollector,
}) => {
  replay.setCase({
    site: 'mistral',
    name: 'simple-turn',
    conversationId: THREAD,
    prompt: 'What is the capital of France?',
    completionPath: CHAT_PATH,
  });
  await seedSettings(serviceWorker, {
    enabled: true,
    retention: 'full',
    endpoint: mockCollector.url,
    sites: { claude_web: true, chatgpt_web: true, perplexity_web: true, gemini_web: true, mistral_web: true },
  });

  const page = await context.newPage();
  await page.goto(`https://chat.mistral.ai/chat?conv=${THREAD}`);
  await expect(page.locator('[data-testid="assistant-message"]')).toHaveAttribute('data-complete', '1');
  await expect
    .poll(() => recordByAction(mockCollector.received, 'agent.response.completed'), { timeout: 10_000 })
    .toBeTruthy();

  const res = resourceAttrs(mockCollector.received[0]);
  expect(res['beacon.harness.name']).toBe('mistral_web');
  expect(res['gen_ai.provider.name']).toBe('mistral_ai');
  expect(typeof res['user_agent.name']).toBe('string');
  expect(typeof res['user_agent.version']).toBe('string');

  const prompt = flatAttrs(recordByAction(mockCollector.received, 'prompt.submitted')!.attributes);
  expect(prompt['beacon.prompt.text']).toBe('What is the capital of France?');
  expect(prompt['beacon.session.id']).toBe(THREAD);

  const answer = flatAttrs(recordByAction(mockCollector.received, 'agent.response.completed')!.attributes);
  expect(answer['gen_ai.conversation.id']).toBe(THREAD);
  expect(answer['gen_ai.request.model']).toBe('mistral-large-latest');
  expect(answer['gen_ai.response.model']).toBe('mistral-large-latest');
  const [message] = JSON.parse(String(answer['gen_ai.output.messages']));
  expect(message.parts[0].content).toBe('Paris is the capital of France.');

  // Privacy: stableAnonymousIdentifier must never appear in emitted OTLP.
  expect(JSON.stringify(mockCollector.received)).not.toContain('anon-replay-secret');
});

test('a follow-up in the same chat is recorded in the same session as its own turn', async ({
  context,
  serviceWorker,
  replay,
  mockCollector,
}) => {
  replay.setCase({
    site: 'mistral',
    name: 'simple-turn',
    conversationId: THREAD,
    prompt: 'What is the capital of France?',
    completionPath: CHAT_PATH,
  });
  await seedSettings(serviceWorker, {
    enabled: true,
    retention: 'full',
    endpoint: mockCollector.url,
    sites: { claude_web: true, chatgpt_web: true, perplexity_web: true, gemini_web: true, mistral_web: true },
  });

  const first = await context.newPage();
  await first.goto(`https://chat.mistral.ai/chat?conv=${THREAD}`);
  await expect(first.locator('[data-testid="assistant-message"]')).toHaveAttribute('data-complete', '1');
  await expect
    .poll(
      () =>
        allRecords(mockCollector.received).filter(
          (r) => flatAttrs(r.attributes)['beacon.event.action'] === 'agent.response.completed',
        ).length,
      { timeout: 10_000 },
    )
    .toBe(1);

  replay.setCase({
    site: 'mistral',
    name: 'followup-turn',
    conversationId: THREAD,
    prompt: 'What river flows through it?',
    completionPath: CHAT_PATH,
  });
  const second = await context.newPage();
  await second.goto(`https://chat.mistral.ai/chat?conv=${THREAD}`);
  await expect(second.locator('[data-testid="assistant-message"]')).toHaveAttribute('data-complete', '1');

  const answers = () =>
    allRecords(mockCollector.received)
      .map((r) => flatAttrs(r.attributes))
      .filter((a) => a['beacon.event.action'] === 'agent.response.completed');
  await expect.poll(() => answers().length, { timeout: 10_000 }).toBe(2);
  const [a, b] = answers();
  expect(a['beacon.session.id']).toBe(THREAD);
  expect(b['beacon.session.id']).toBe(THREAD);
  expect(a['beacon.prompt.id']).not.toBe(b['beacon.prompt.id']);
});

test('a chat.mistral.ai site switched off records nothing', async ({
  context,
  serviceWorker,
  replay,
  mockCollector,
}) => {
  replay.setCase({
    site: 'mistral',
    name: 'simple-turn',
    conversationId: THREAD,
    prompt: 'What is the capital of France?',
    completionPath: CHAT_PATH,
  });
  await seedSettings(serviceWorker, {
    enabled: true,
    retention: 'full',
    endpoint: mockCollector.url,
    sites: { claude_web: true, chatgpt_web: true, perplexity_web: true, gemini_web: true, mistral_web: false },
  });

  const page = await context.newPage();
  await page.goto(`https://chat.mistral.ai/chat?conv=${THREAD}`);
  await expect(page.locator('[data-testid="assistant-message"]')).toHaveAttribute('data-complete', '1');
  await page.waitForTimeout(2_000);
  expect(mockCollector.received).toHaveLength(0);
});
