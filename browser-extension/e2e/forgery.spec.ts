// A script on the chat page must not be able to forge telemetry. The old bridge
// took any window.postMessage tagged '__beacon_intercept__'; now events travel
// only over the private port handed over at document_start, so forged window
// messages and forged port hand-overs from page scripts are ignored, while the
// real turn is still captured.
import { test, expect, seedSettings } from './fixtures.js';
import { allRecords, flatAttrs, recordByAction, resourceAttrs } from './helpers/otlp-assertions.js';

const CONV = '11111111-2222-3333-4444-555555555555';
const BARRIER = '33333333-4444-5555-6666-777777777777';
const COMPLETION_PATH = '/api/organizations/org-test/chat_conversations/{conv}/completion';
const FORGED = 'FORGED PROMPT FROM A PAGE SCRIPT';

test.beforeEach(async ({ mockCollector }) => {
  mockCollector.reset();
});

test('page scripts cannot inject telemetry, and the real turn is still captured', async ({
  context,
  serviceWorker,
  replay,
  mockCollector,
  extensionId,
}) => {
  replay.setCase({
    site: 'claude',
    name: 'simple-turn',
    conversationId: CONV,
    prompt: 'What is the capital of France?',
    completionPath: COMPLETION_PATH,
  });
  replay.setCase({
    site: 'claude',
    name: 'simple-turn',
    conversationId: BARRIER,
    prompt: 'A later real turn',
    completionPath: COMPLETION_PATH,
  });
  await seedSettings(serviceWorker, {
    enabled: true,
    retention: 'full',
    endpoint: mockCollector.url,
    sites: { claude_web: true, chatgpt_web: true },
  });

  const page = await context.newPage();
  await page.goto(`https://claude.ai/chat?conv=${CONV}`);
  await expect(page.locator('[data-testid="assistant-message"]')).toHaveAttribute('data-complete', '1');
  await expect
    .poll(() => recordByAction(mockCollector.received, 'agent.response.completed'), { timeout: 10_000 })
    .toBeTruthy();

  // Everything below runs in the page's own world, as any site script would.
  const probe = await page.evaluate(
    async ({ forged, conv, path, extensionId }) => {
      const url = path.replace('{conv}', conv);
      const body = JSON.stringify({ prompt: forged, conversation_id: conv });
      const sse =
        'event: message_start\ndata: {"type":"message_start","message":{"id":"msg_forged","model":"forged-model"}}\n\n';

      // 1. The old bridge: tagged window messages, with guessable ids.
      for (const reqId of [1, 2, 3, 'forged-request-0001']) {
        window.postMessage({ source: '__beacon_intercept__', event: { kind: 'request', reqId, url, method: 'POST', body } }, '*');
        window.postMessage({ source: '__beacon_intercept__', event: { kind: 'chunk', reqId, chunk: sse } }, '*');
        window.postMessage({ source: '__beacon_intercept__', event: { kind: 'done', reqId } }, '*');
      }

      // 2. Ask for the port again, and listen for it.
      let stolen = 0;
      window.addEventListener('__beacon_port__', (e) => {
        if ((e as MessageEvent).ports?.length) stolen++;
      });
      window.dispatchEvent(new Event('__beacon_hello__'));
      const stolenOnHello = stolen;

      // 3. Offer the content script a port of our own.
      const ch = new MessageChannel();
      const claimed = !window.dispatchEvent(new MessageEvent('__beacon_port__', { ports: [ch.port2], cancelable: true }));
      const reqId = 'forged-request-0002';
      for (const ev of [
        { kind: 'request', reqId, url, method: 'POST', body },
        { kind: 'chunk', reqId, chunk: sse },
        { kind: 'done', reqId },
      ]) {
        ch.port1.postMessage(JSON.stringify(ev));
      }

      // 4. The interceptor bundle is no longer web-accessible.
      let fingerprintable = true;
      try {
        await fetch(`chrome-extension://${extensionId}/interceptor.js`);
      } catch {
        fingerprintable = false;
      }
      return { stolen: stolenOnHello, claimed, fingerprintable };
    },
    { forged: FORGED, conv: CONV, path: COMPLETION_PATH, extensionId },
  );

  expect(probe.stolen).toBe(0);
  expect(probe.claimed).toBe(false);
  expect(probe.fingerprintable).toBe(false);

  // A later real turn is a barrier: delivery is ordered, so once it has landed,
  // anything the forged events had produced would have landed before it.
  const later = await context.newPage();
  await later.goto(`https://claude.ai/chat?conv=${BARRIER}`);
  await expect(later.locator('[data-testid="assistant-message"]')).toHaveAttribute('data-complete', '1');
  const prompts = () =>
    allRecords(mockCollector.received)
      .map((r) => flatAttrs(r.attributes))
      .filter((a) => a['beacon.event.action'] === 'prompt.submitted')
      .map((a) => a['beacon.prompt.text']);
  await expect.poll(prompts, { timeout: 10_000 }).toContain('A later real turn');
  expect(prompts()).toEqual(['What is the capital of France?', 'A later real turn']);
  expect(JSON.stringify(mockCollector.received)).not.toContain(FORGED);
  expect(JSON.stringify(mockCollector.received)).not.toContain('forged-model');
});

// The adapter is chosen by the host of the page that sent the request, never by the request's
// URL, so a page on another origin that fetches perplexity.ai's ask path (here a claude.ai page,
// whose fetch the interceptor tees because the path looks like a chat request) records nothing as
// perplexity_web.
test('a page on another origin cannot submit perplexity_web turns', async ({
  context,
  serviceWorker,
  replay,
  mockCollector,
}) => {
  replay.setCase({
    site: 'perplexity',
    name: 'auto',
    conversationId: 'elsewhere',
    prompt: 'What causes ocean tides?',
    completionPath: '/rest/sse/perplexity_ask',
    chunkSize: 1024,
  });
  replay.setCase({
    site: 'claude',
    name: 'simple-turn',
    conversationId: BARRIER,
    prompt: 'A later real turn',
    completionPath: COMPLETION_PATH,
  });
  await seedSettings(serviceWorker, {
    enabled: true,
    retention: 'full',
    endpoint: mockCollector.url,
    sites: { claude_web: true, chatgpt_web: true, perplexity_web: true },
  });

  const page = await context.newPage();
  await page.goto('https://claude.ai/chat?conv=elsewhere');
  await expect(page.locator('[data-testid="assistant-message"]')).toHaveAttribute('data-complete', '1');

  // A real claude.ai turn afterwards is the barrier: once it arrives, the forged stream has been
  // through the service worker too.
  const barrier = await context.newPage();
  await barrier.goto(`https://claude.ai/chat?conv=${BARRIER}`);
  await expect
    .poll(() => recordByAction(mockCollector.received, 'agent.response.completed'), { timeout: 10_000 })
    .toBeTruthy();

  const harnesses = mockCollector.received.map((env) => resourceAttrs(env)['beacon.harness.name']);
  expect(harnesses).not.toContain('perplexity_web');
  for (const record of allRecords(mockCollector.received)) {
    expect(flatAttrs(record.attributes)['beacon.prompt.text']).not.toBe('What causes ocean tides?');
  }
});

// The same rule for Gemini: adapterForHost runs on the page that sent the request, so a
// claude.ai page cannot make a request look like a gemini.google.com StreamGenerate turn.
test('a page on another origin cannot submit gemini_web turns', async ({
  context,
  serviceWorker,
  replay,
  mockCollector,
}) => {
  replay.setCase({
    site: 'gemini',
    name: 'simple-turn',
    conversationId: 'elsewhere',
    prompt: 'What is the capital of France?',
    completionPath: '/_/BardChatUi/data/assistant.lamda.BardFrontendService/StreamGenerate',
    requestStyle: 'xhr',
  });
  replay.setCase({
    site: 'claude',
    name: 'simple-turn',
    conversationId: BARRIER,
    prompt: 'A later real turn',
    completionPath: COMPLETION_PATH,
  });
  await seedSettings(serviceWorker, {
    enabled: true,
    retention: 'full',
    endpoint: mockCollector.url,
    sites: { claude_web: true, chatgpt_web: true, perplexity_web: true, gemini_web: true, ai_studio_web: true },
  });

  const page = await context.newPage();
  await page.goto('https://claude.ai/chat?conv=elsewhere');
  await expect(page.locator('[data-testid="assistant-message"]')).toHaveAttribute('data-complete', '1');

  const barrier = await context.newPage();
  await barrier.goto(`https://claude.ai/chat?conv=${BARRIER}`);
  await expect
    .poll(() => recordByAction(mockCollector.received, 'agent.response.completed'), { timeout: 10_000 })
    .toBeTruthy();

  const harnesses = mockCollector.received.map((env) => resourceAttrs(env)['beacon.harness.name']);
  expect(harnesses).not.toContain('gemini_web');
  for (const record of allRecords(mockCollector.received)) {
    expect(flatAttrs(record.attributes)['beacon.prompt.text']).not.toBe('What is the capital of France?');
  }
});

// The same rule for AI Studio, whose generation call goes to another origin from any page.
test('a page on another origin cannot submit ai_studio_web turns', async ({
  context,
  serviceWorker,
  replay,
  mockCollector,
}) => {
  replay.setCase({
    site: 'aistudio',
    name: 'simple-turn',
    conversationId: 'elsewhere',
    prompt: 'What is the capital of France?',
    completionOrigin: 'https://alkalimakersuite-pa.clients6.google.com',
    completionPath: '/$rpc/google.internal.alkali.applications.makersuite.v1.MakerSuiteService/GenerateContent',
    requestStyle: 'xhr',
  });
  replay.setCase({
    site: 'claude',
    name: 'simple-turn',
    conversationId: BARRIER,
    prompt: 'A later real turn',
    completionPath: COMPLETION_PATH,
  });
  await seedSettings(serviceWorker, {
    enabled: true,
    retention: 'full',
    endpoint: mockCollector.url,
    sites: { claude_web: true, chatgpt_web: true, perplexity_web: true, gemini_web: true, ai_studio_web: true },
  });

  const page = await context.newPage();
  await page.goto('https://claude.ai/chat?conv=elsewhere');
  await expect(page.locator('[data-testid="assistant-message"]')).toHaveAttribute('data-complete', '1');

  const barrier = await context.newPage();
  await barrier.goto(`https://claude.ai/chat?conv=${BARRIER}`);
  await expect
    .poll(() => recordByAction(mockCollector.received, 'agent.response.completed'), { timeout: 10_000 })
    .toBeTruthy();

  const harnesses = mockCollector.received.map((env) => resourceAttrs(env)['beacon.harness.name']);
  expect(harnesses).not.toContain('ai_studio_web');
  for (const record of allRecords(mockCollector.received)) {
    expect(flatAttrs(record.attributes)['beacon.prompt.text']).not.toBe('What is the capital of France?');
  }
});
