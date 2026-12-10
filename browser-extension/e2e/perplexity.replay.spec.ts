import { test, expect, seedSettings } from './fixtures.js';
import { allRecords, flatAttrs, recordByAction, resourceAttrs } from './helpers/otlp-assertions.js';

// Ids are the sanitized ones in fixtures/perplexity (README.md there). The replay server keys a
// case by conversationId and serves its page at ?conv=<id>; Perplexity's thread id comes back in
// the stream (context_uuid), so these keys only pick the fixture.
const ASK_PATH = '/rest/sse/perplexity_ask';
// 1 KB pieces: still split mid-frame (the frames run to several KB), sent in a few hundred ticks.
const PERPLEXITY_CHUNK = 1024;
const AUTO_THREAD = '00000000-0000-4000-8000-000000000002';
const FOLLOWUP_THREAD = '00000000-0000-4000-8000-000000000044';

test.beforeEach(async ({ mockCollector }) => {
  mockCollector.reset();
});

test('captures a recorded perplexity.ai answer end-to-end into normalized OTLP', async ({
  context,
  serviceWorker,
  replay,
  mockCollector,
}) => {
  replay.setCase({ site: 'perplexity', name: 'auto', conversationId: 'auto', prompt: 'What causes ocean tides?', completionPath: ASK_PATH, chunkSize: PERPLEXITY_CHUNK });
  await seedSettings(serviceWorker, {
    enabled: true,
    retention: 'full',
    endpoint: mockCollector.url,
    sites: { claude_web: true, chatgpt_web: true, perplexity_web: true },
  });

  const page = await context.newPage();
  await page.goto('https://www.perplexity.ai/');
  await expect(page.locator('[data-testid="assistant-message"]')).toHaveAttribute('data-complete', '1');
  await expect
    .poll(() => recordByAction(mockCollector.received, 'agent.response.completed'), { timeout: 10_000 })
    .toBeTruthy();

  const res = resourceAttrs(mockCollector.received[0]);
  expect(res['beacon.harness.name']).toBe('perplexity_web');
  expect(res['gen_ai.provider.name']).toBe('perplexity');
  expect(typeof res['user_agent.name']).toBe('string');
  expect(typeof res['user_agent.version']).toBe('string');

  const prompt = flatAttrs(recordByAction(mockCollector.received, 'prompt.submitted')!.attributes);
  expect(prompt['beacon.prompt.text']).toBe('What causes ocean tides?');
  expect(prompt['beacon.session.id']).toBe(AUTO_THREAD);

  const answer = flatAttrs(recordByAction(mockCollector.received, 'agent.response.completed')!.attributes);
  expect(answer['gen_ai.conversation.id']).toBe(AUTO_THREAD);
  expect(answer['gen_ai.request.model']).toBe('turbo');
  expect(answer['gen_ai.response.model']).toBe('turbo');
  const [message] = JSON.parse(String(answer['gen_ai.output.messages']));
  expect(message.parts[0].content).toHaveLength(1804);

  const search = flatAttrs(recordByAction(mockCollector.received, 'tool.invoked')!.attributes);
  expect(search['gen_ai.tool.call.name']).toBe('web_search');
  expect(JSON.parse(String(search['gen_ai.tool.call.arguments']))).toEqual({ queries: ['What causes ocean tides?'] });
  expect(JSON.parse(String(search['gen_ai.tool.call.result'])).results).toHaveLength(10);
});

test('a follow-up in the same thread is recorded in the same session as its own turn', async ({
  context,
  serviceWorker,
  replay,
  mockCollector,
}) => {
  replay.setCase({ site: 'perplexity', name: 'followup-1', conversationId: 'first', prompt: 'What causes ocean tides?', completionPath: ASK_PATH, chunkSize: PERPLEXITY_CHUNK });
  await seedSettings(serviceWorker, {
    enabled: true,
    retention: 'full',
    endpoint: mockCollector.url,
    sites: { claude_web: true, chatgpt_web: true, perplexity_web: true },
  });
  const first = await context.newPage();
  await first.goto('https://www.perplexity.ai/?conv=first');
  await expect(first.locator('[data-testid="assistant-message"]')).toHaveAttribute('data-complete', '1');
  await expect
    .poll(() => allRecords(mockCollector.received).filter((r) => flatAttrs(r.attributes)['beacon.event.action'] === 'agent.response.completed').length, { timeout: 10_000 })
    .toBe(1);

  // The replay server matches the ask POST by path, so the second case replaces the first.
  replay.setCase({ site: 'perplexity', name: 'followup-2', conversationId: 'first', prompt: 'How strong are tides during a full moon?', completionPath: ASK_PATH, chunkSize: PERPLEXITY_CHUNK });
  const second = await context.newPage();
  await second.goto('https://www.perplexity.ai/?conv=first');
  await expect(second.locator('[data-testid="assistant-message"]')).toHaveAttribute('data-complete', '1');

  const answers = () =>
    allRecords(mockCollector.received)
      .map((r) => flatAttrs(r.attributes))
      .filter((a) => a['beacon.event.action'] === 'agent.response.completed');
  await expect.poll(() => answers().length, { timeout: 10_000 }).toBe(2);
  const [a, b] = answers();
  expect(a['beacon.session.id']).toBe(FOLLOWUP_THREAD);
  expect(b['beacon.session.id']).toBe(FOLLOWUP_THREAD);
  expect(a['beacon.prompt.id']).not.toBe(b['beacon.prompt.id']);
});

test('a perplexity.ai site switched off records nothing', async ({ context, serviceWorker, replay, mockCollector }) => {
  replay.setCase({ site: 'perplexity', name: 'auto', conversationId: 'auto', prompt: 'What causes ocean tides?', completionPath: ASK_PATH, chunkSize: PERPLEXITY_CHUNK });
  await seedSettings(serviceWorker, {
    enabled: true,
    retention: 'full',
    endpoint: mockCollector.url,
    sites: { claude_web: true, chatgpt_web: true, perplexity_web: false },
  });
  const page = await context.newPage();
  await page.goto('https://www.perplexity.ai/');
  await expect(page.locator('[data-testid="assistant-message"]')).toHaveAttribute('data-complete', '1');
  // Give the service worker the time a recorded turn takes to arrive, then check nothing did.
  await page.waitForTimeout(2_000);
  expect(mockCollector.received).toHaveLength(0);
});
