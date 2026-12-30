import { test, expect, seedSettings } from './fixtures.js';
import { allRecords, flatAttrs, recordByAction, resourceAttrs } from './helpers/otlp-assertions.js';

const COMPLETION_PATH = '/api/v0/chat/completion';
const SESSION_ID = '00000000-0000-4000-8000-000000000101';

test.beforeEach(async ({ mockCollector }) => {
  mockCollector.reset();
});

test('captures a DeepSeek chat.deepseek.com turn end-to-end into normalized OTLP', async ({
  context,
  serviceWorker,
  replay,
  mockCollector,
}) => {
  replay.setCase({
    site: 'deepseek',
    name: 'simple-turn',
    conversationId: SESSION_ID,
    prompt: 'What is the capital of France?',
    completionPath: COMPLETION_PATH,
  });
  await seedSettings(serviceWorker, {
    enabled: true,
    retention: 'full',
    endpoint: mockCollector.url,
    sites: { claude_web: true, chatgpt_web: true, perplexity_web: true, gemini_web: true, deepseek_web: true },
  });

  const page = await context.newPage();
  await page.goto(`https://chat.deepseek.com/?conv=${SESSION_ID}`);
  await expect(page.locator('[data-testid="assistant-message"]')).toHaveAttribute('data-complete', '1');
  await expect
    .poll(() => recordByAction(mockCollector.received, 'agent.response.completed'), { timeout: 10_000 })
    .toBeTruthy();

  const res = resourceAttrs(mockCollector.received[0]);
  expect(res['beacon.harness.name']).toBe('deepseek_web');
  expect(res['gen_ai.provider.name']).toBe('deepseek');
  expect(typeof res['user_agent.name']).toBe('string');
  expect(typeof res['user_agent.version']).toBe('string');

  const prompt = flatAttrs(recordByAction(mockCollector.received, 'prompt.submitted')!.attributes);
  expect(prompt['beacon.prompt.text']).toBe('What is the capital of France?');
  expect(prompt['beacon.session.id']).toBe(SESSION_ID);

  const answer = flatAttrs(recordByAction(mockCollector.received, 'agent.response.completed')!.attributes);
  expect(answer['gen_ai.conversation.id']).toBe(SESSION_ID);
  expect(answer['gen_ai.response.model']).toBe('deepseek-chat');
  const [message] = JSON.parse(String(answer['gen_ai.output.messages']));
  expect(message.parts[0].content).toBe('The capital of France is Paris.');
});

test('a follow-up in the same DeepSeek session records as its own turn in the same session', async ({
  context,
  serviceWorker,
  replay,
  mockCollector,
}) => {
  replay.setCase({
    site: 'deepseek',
    name: 'simple-turn',
    conversationId: SESSION_ID,
    prompt: 'What is the capital of France?',
    completionPath: COMPLETION_PATH,
  });
  await seedSettings(serviceWorker, {
    enabled: true,
    retention: 'full',
    endpoint: mockCollector.url,
    sites: { claude_web: true, chatgpt_web: true, perplexity_web: true, gemini_web: true, deepseek_web: true },
  });

  const first = await context.newPage();
  await first.goto(`https://chat.deepseek.com/?conv=${SESSION_ID}`);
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
    site: 'deepseek',
    name: 'followup-turn',
    conversationId: SESSION_ID,
    prompt: 'What river is it on?',
    completionPath: COMPLETION_PATH,
  });
  const second = await context.newPage();
  await second.goto(`https://chat.deepseek.com/?conv=${SESSION_ID}`);
  await expect(second.locator('[data-testid="assistant-message"]')).toHaveAttribute('data-complete', '1');

  const answers = () =>
    allRecords(mockCollector.received)
      .map((r) => flatAttrs(r.attributes))
      .filter((a) => a['beacon.event.action'] === 'agent.response.completed');
  await expect.poll(() => answers().length, { timeout: 10_000 }).toBe(2);
  const [a, b] = answers();
  expect(a['beacon.session.id']).toBe(SESSION_ID);
  expect(b['beacon.session.id']).toBe(SESSION_ID);
  expect(a['beacon.prompt.id']).not.toBe(b['beacon.prompt.id']);
});

test('a DeepSeek site switched off records nothing', async ({ context, serviceWorker, replay, mockCollector }) => {
  replay.setCase({
    site: 'deepseek',
    name: 'simple-turn',
    conversationId: SESSION_ID,
    prompt: 'What is the capital of France?',
    completionPath: COMPLETION_PATH,
  });
  await seedSettings(serviceWorker, {
    enabled: true,
    retention: 'full',
    endpoint: mockCollector.url,
    sites: { claude_web: true, chatgpt_web: true, perplexity_web: true, gemini_web: true, deepseek_web: false },
  });
  const page = await context.newPage();
  await page.goto(`https://chat.deepseek.com/?conv=${SESSION_ID}`);
  await expect(page.locator('[data-testid="assistant-message"]')).toHaveAttribute('data-complete', '1');
  await page.waitForTimeout(2_000);
  expect(mockCollector.received).toHaveLength(0);
});
