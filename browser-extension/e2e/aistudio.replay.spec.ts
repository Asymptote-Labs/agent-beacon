import { test, expect, seedSettings } from './fixtures.js';
import { flatAttrs, recordByAction, resourceAttrs } from './helpers/otlp-assertions.js';

const PROMPT_ID = '1FixturePromptId';
const CASE = {
  site: 'aistudio',
  name: 'simple-turn',
  conversationId: PROMPT_ID,
  prompt: 'What is the capital of France?',
  completionOrigin: 'https://alkalimakersuite-pa.clients6.google.com',
  completionPath: '/$rpc/google.internal.alkali.applications.makersuite.v1.MakerSuiteService/GenerateContent',
  requestStyle: 'xhr' as const,
};
const SITES = { claude_web: true, chatgpt_web: true, perplexity_web: true, gemini_web: true, ai_studio_web: true };

test.beforeEach(async ({ mockCollector }) => {
  mockCollector.reset();
});

test('captures a cross-origin AI Studio turn end-to-end into normalized OTLP', async ({
  context,
  serviceWorker,
  replay,
  mockCollector,
}) => {
  replay.setCase(CASE);
  await seedSettings(serviceWorker, { enabled: true, retention: 'full', endpoint: mockCollector.url, sites: SITES });

  const page = await context.newPage();
  await page.goto(`https://aistudio.google.com/prompts/${PROMPT_ID}`);
  const message = page.locator('[data-testid="assistant-message"]');
  await expect(message).toHaveAttribute('data-complete', '1');
  await expect(message).toContainText(' is Paris.');
  await expect
    .poll(() => recordByAction(mockCollector.received, 'agent.response.completed'), { timeout: 10_000 })
    .toBeTruthy();

  const res = resourceAttrs(mockCollector.received[0]);
  expect(res['beacon.harness.name']).toBe('ai_studio_web');
  expect(res['gen_ai.provider.name']).toBe('gcp.gemini');

  const prompt = flatAttrs(recordByAction(mockCollector.received, 'prompt.submitted')!.attributes);
  expect(prompt['beacon.prompt.text']).toBe(CASE.prompt);
  expect(prompt['beacon.session.id']).toBe(PROMPT_ID);

  const answer = flatAttrs(recordByAction(mockCollector.received, 'agent.response.completed')!.attributes);
  expect(answer['gen_ai.request.model']).toBe('gemini-3.8-flash');
  const [output] = JSON.parse(String(answer['gen_ai.output.messages']));
  expect(output.parts[0].content).toBe('The capital of France is Paris.');
  expect(Number(answer['gen_ai.usage.input_tokens'])).toBe(41);
  expect(Number(answer['gen_ai.usage.cache_read.input_tokens'])).toBe(30);
  expect(Number(answer['gen_ai.usage.output_tokens'])).toBe(30);
  expect(JSON.stringify(mockCollector.received)).not.toContain('FIXTURE-');
});

test('AI Studio switched off records nothing', async ({ context, serviceWorker, replay, mockCollector }) => {
  replay.setCase(CASE);
  await seedSettings(serviceWorker, {
    enabled: true,
    retention: 'full',
    endpoint: mockCollector.url,
    sites: { ...SITES, ai_studio_web: false },
  });
  const page = await context.newPage();
  await page.goto(`https://aistudio.google.com/prompts/${PROMPT_ID}`);
  await expect(page.locator('[data-testid="assistant-message"]')).toHaveAttribute('data-complete', '1');
  await page.waitForTimeout(2_000);
  expect(mockCollector.received).toHaveLength(0);
});
