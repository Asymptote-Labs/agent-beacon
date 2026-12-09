import { test, expect, seedSettings } from './fixtures.js';
import { allRecords, flatAttrs, recordByAction, resourceAttrs } from './helpers/otlp-assertions.js';

// conversation id embedded in the fixture's resume_conversation_token
const CONV = '6a73b75a-18d8-83ea-bbcf-984208806963';
const COMPLETION_PATH = '/backend-api/f/conversation';

test.beforeEach(async ({ mockCollector }) => {
  mockCollector.reset();
});

test('captures a simple ChatGPT turn end-to-end into normalized OTLP', async ({
  context,
  serviceWorker,
  replay,
  mockCollector,
}) => {
  replay.setCase({
    site: 'chatgpt',
    name: 'simple-turn',
    conversationId: CONV,
    prompt: 'good evening',
    completionPath: COMPLETION_PATH,
  });
  await seedSettings(serviceWorker, {
    enabled: true,
    retention: 'full',
    endpoint: mockCollector.url,
    sites: { claude_web: true, chatgpt_web: true },
  });

  const page = await context.newPage();
  await page.goto('https://chatgpt.com/');
  await expect(page.locator('[data-testid="assistant-message"]')).toHaveAttribute(
    'data-complete',
    '1',
  );

  await expect.poll(() => mockCollector.received.length, { timeout: 10_000 }).toBeGreaterThan(0);

  const res = resourceAttrs(mockCollector.received[0]);
  expect(res['beacon.harness.name']).toBe('chatgpt_web');
  expect(res['gen_ai.provider.name']).toBe('openai');

  // Prompt lands on its own prompt.submitted record with the conv id from the stream.
  const promptRec = recordByAction(mockCollector.received, 'prompt.submitted');
  expect(promptRec, 'a prompt.submitted record should have been delivered').toBeTruthy();
  const promptAttrs = flatAttrs(promptRec!.attributes);
  expect(promptAttrs['beacon.prompt.text']).toBe('good evening');
  expect(promptAttrs['beacon.session.id']).toBe(CONV);
  expect(JSON.parse(String(promptAttrs['gen_ai.input.messages']))).toEqual([
    { role: 'user', parts: [{ type: 'text', content: 'good evening' }] },
  ]);

  // Response lands on the agent.response.completed record.
  const rec = recordByAction(mockCollector.received, 'agent.response.completed');
  expect(rec, 'a completed-response record should have been delivered').toBeTruthy();
  const attrs = flatAttrs(rec!.attributes);
  expect(attrs['gen_ai.conversation.id']).toBe(CONV);
  expect(attrs['gen_ai.response.model']).toBe('gpt-5-6-thinking');
  expect(JSON.parse(String(attrs['gen_ai.output.messages']))).toEqual([
    { role: 'assistant', parts: [{ type: 'text', content: 'Good evening! Hello to you as well. Hope your day is going well.' }] },
  ]);
});

test('captures an answer split around a web search once, with the search as a tool call', async ({
  context,
  serviceWorker,
  replay,
  mockCollector,
}) => {
  const SPLIT_CONV = '6adb0000-0000-8000-8000-000000000001';
  replay.setCase({
    site: 'chatgpt',
    name: 'web-search-split',
    conversationId: SPLIT_CONV,
    prompt: 'Boston Marathon',
    completionPath: COMPLETION_PATH,
  });
  await seedSettings(serviceWorker, {
    enabled: true,
    retention: 'full',
    endpoint: mockCollector.url,
    sites: { claude_web: true, chatgpt_web: true },
  });

  const page = await context.newPage();
  await page.goto('https://chatgpt.com/');
  await expect(page.locator('[data-testid="assistant-message"]')).toHaveAttribute(
    'data-complete',
    '1',
  );
  await expect
    .poll(() => recordByAction(mockCollector.received, 'tool.invoked'), { timeout: 10_000 })
    .toBeTruthy();

  const resp = flatAttrs(recordByAction(mockCollector.received, 'agent.response.completed')!.attributes);
  expect(JSON.parse(String(resp['gen_ai.output.messages']))).toEqual([
    {
      role: 'assistant',
      parts: [{ type: 'text', content: "The Boston Marathon is the world's oldest annual marathon.\n\n**Next race:** Monday, April 19, 2027." }],
    },
  ]);
  const tool = flatAttrs(recordByAction(mockCollector.received, 'tool.invoked')!.attributes);
  expect(tool['gen_ai.tool.call.name']).toBe('web_search');
  expect(JSON.parse(String(tool['gen_ai.tool.call.arguments']))).toEqual({ queries: ['2027 Boston Marathon date'] });
  expect(JSON.parse(String(tool['gen_ai.tool.call.result'])).search_result_groups).toHaveLength(1);
});

// The handoff fixtures are synthetic (see test/unit/chatgpt.handoff.test.ts): the resume
// endpoint and its {conversation_id, offset} body are from a real handed-off turn.
test('records a turn handed off to the resume endpoint once, under its conversation id', async ({
  context,
  serviceWorker,
  replay,
  mockCollector,
}) => {
  const conv = '6b17fd76-0000-4000-8000-00000000c0de';
  replay.setCase({
    site: 'chatgpt',
    name: 'handoff-send',
    conversationId: conv,
    prompt: 'How does Raft work?',
    completionPath: COMPLETION_PATH,
    resume: { path: '/backend-api/f/conversation/resume', name: 'handoff-resume' },
  });
  await seedSettings(serviceWorker, {
    enabled: true,
    retention: 'full',
    endpoint: mockCollector.url,
    sites: { claude_web: true, chatgpt_web: true },
  });

  const page = await context.newPage();
  await page.goto(`https://chatgpt.com/?conv=${conv}`);
  await expect(page.locator('[data-testid="assistant-message"]')).toHaveAttribute('data-complete', '1');

  await expect
    .poll(() => recordByAction(mockCollector.received, 'agent.response.completed'), { timeout: 10_000 })
    .toBeTruthy();

  const actions = allRecords(mockCollector.received).map((r) => flatAttrs(r.attributes)['beacon.event.action']);
  expect(actions.filter((a) => a === 'prompt.submitted')).toHaveLength(1);
  expect(actions.filter((a) => String(a).startsWith('agent.response'))).toHaveLength(1);

  const prompt = flatAttrs(recordByAction(mockCollector.received, 'prompt.submitted')!.attributes);
  expect(prompt['beacon.prompt.text']).toBe('How does Raft work?');
  expect(prompt['beacon.session.id']).toBe(conv);

  const attrs = flatAttrs(recordByAction(mockCollector.received, 'agent.response.completed')!.attributes);
  expect(attrs['gen_ai.conversation.id']).toBe(conv);
  expect(JSON.parse(String(attrs['gen_ai.output.messages']))).toEqual([
    {
      role: 'assistant',
      parts: [{ type: 'text', content: 'Raft elects a leader with randomized timeouts, then replicates its log to followers.' }],
    },
  ]);
});

// background-send.sse and background-conversation.json are synthetic, shaped like a recorded
// background-tab turn (see test/unit/chatgpt.background.test.ts).
test('records a background-tab turn complete when the page cancels its stream for the conversation JSON', async ({
  context,
  serviceWorker,
  replay,
  mockCollector,
}) => {
  const conv = '6b18110b-0000-4000-8000-00000000b6a0';
  replay.setCase({
    site: 'chatgpt',
    name: 'background-send',
    conversationId: conv,
    prompt: 'How many solutions does the eight queens puzzle have?',
    completionPath: COMPLETION_PATH,
    snapshot: { name: 'background-conversation' },
  });
  await seedSettings(serviceWorker, {
    enabled: true,
    retention: 'full',
    endpoint: mockCollector.url,
    sites: { claude_web: true, chatgpt_web: true },
  });

  const page = await context.newPage();
  await page.goto(`https://chatgpt.com/?conv=${conv}`);
  await expect(page.locator('[data-testid="assistant-message"]')).toHaveAttribute('data-complete', '1');

  await expect
    .poll(() => recordByAction(mockCollector.received, 'agent.response.completed'), { timeout: 10_000 })
    .toBeTruthy();

  const actions = allRecords(mockCollector.received).map((r) => flatAttrs(r.attributes)['beacon.event.action']);
  expect(actions.filter((a) => a === 'prompt.submitted')).toHaveLength(1);
  expect(actions.filter((a) => String(a).startsWith('agent.response'))).toHaveLength(1);

  const attrs = flatAttrs(recordByAction(mockCollector.received, 'agent.response.completed')!.attributes);
  expect(attrs['gen_ai.conversation.id']).toBe(conv);
  expect(JSON.parse(String(attrs['gen_ai.output.messages']))).toEqual([
    {
      role: 'assistant',
      parts: [{ type: 'text', content: 'There are 92 solutions on an 8×8 board, 12 of them distinct up to rotation and reflection.' }],
    },
  ]);
});
