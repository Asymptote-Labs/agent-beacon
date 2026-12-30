import { beforeEach, describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { mistralAdapter, resetMistralPendingPrompts } from '../../src/adapters/mistral.js';
import { looksLikeChatRequest } from '../../src/adapters/adapter.js';
import type { ChatTurn } from '../../src/shared/types.js';
import { turnToEnvelope } from '../../src/shared/normalize.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const FIXTURES = path.join(__dirname, '..', '..', 'fixtures', 'mistral');
const fixture = (name: string) => readFileSync(path.join(FIXTURES, `${name}.sse`), 'utf8');
const CHAT_URL = 'https://chat.mistral.ai/api/chat';
const NEW_CHAT_URL = 'https://chat.mistral.ai/api/trpc/message.newChat?batch=1';

function runChat(body: string, requestBody: string | null, chunkSize = 7): ChatTurn | null {
  const parser = mistralAdapter.createParser('req-mistral-0001');
  parser.onRequest(CHAT_URL, 'POST', requestBody);
  for (let i = 0; i < body.length; i += chunkSize) parser.onChunk(body.slice(i, i + chunkSize));
  parser.onDone();
  return parser.getTurn();
}

beforeEach(() => {
  resetMistralPendingPrompts();
});

describe('mistral adapter: which requests it reads', () => {
  it('matches chat.mistral.ai only', () => {
    expect(mistralAdapter.matchesHost('chat.mistral.ai')).toBe(true);
    expect(mistralAdapter.matchesHost('mistral.ai')).toBe(false);
    expect(mistralAdapter.matchesHost('console.mistral.ai')).toBe(false);
    expect(mistralAdapter.matchesHost('api.mistral.ai')).toBe(false);
  });

  it('matches POST /api/chat and POST /api/trpc/message.newChat only', () => {
    expect(mistralAdapter.matchesRequest(CHAT_URL, 'POST')).toBe(true);
    expect(mistralAdapter.matchesRequest(`${CHAT_URL}?foo=1`, 'POST')).toBe(true);
    expect(mistralAdapter.matchesRequest(NEW_CHAT_URL, 'POST')).toBe(true);
    expect(mistralAdapter.matchesRequest(CHAT_URL, 'GET')).toBe(false);
    expect(mistralAdapter.matchesRequest('https://chat.mistral.ai/api/chat/history', 'POST')).toBe(false);
    expect(mistralAdapter.matchesRequest('https://chat.mistral.ai/api/trpc/message.all?batch=1', 'GET')).toBe(false);
    expect(mistralAdapter.matchesRequest('https://chat.mistral.ai/api/trpc/user.session?batch=1', 'GET')).toBe(false);
  });

  it('passes looksLikeChatRequest for both Le Chat endpoints', () => {
    expect(looksLikeChatRequest(CHAT_URL)).toBe(true);
    expect(looksLikeChatRequest(NEW_CHAT_URL)).toBe(true);
  });
});

describe('mistral adapter: simple turn', () => {
  const reqBody = JSON.stringify({
    chatId: '00000000-0000-4000-8000-000000000010',
    mode: 'append',
    messageInput: 'What is the capital of France?',
    model: 'mistral-large-latest',
  });
  const turn = runChat(fixture('simple-turn'), reqBody)!;

  it('captures prompt, reply, models, session and turn ids', () => {
    expect(turn.site).toBe('mistral_web');
    expect(turn.sessionId).toBe('00000000-0000-4000-8000-000000000010');
    expect(turn.turnId).toBe(
      '00000000-0000-4000-8000-000000000010:00000000-0000-4000-8000-000000000101',
    );
    expect(turn.promptText).toBe('What is the capital of France?');
    expect(turn.inputMessages).toEqual([{ role: 'user', text: 'What is the capital of France?' }]);
    expect(turn.responseText).toBe('Paris is the capital of France.');
    expect(turn.outputMessages).toEqual([{ role: 'assistant', text: 'Paris is the capital of France.' }]);
    expect(turn.requestModel).toBe('mistral-large-latest');
    expect(turn.responseModel).toBe('mistral-large-latest');
    expect(turn.completedAt).toBeTypeOf('number');
    expect(turn.usage).toBeUndefined();
    expect(turn.toolCalls).toEqual([]);
  });

  it('gives the same turn across arbitrary chunk splits', () => {
    for (const size of [1, 5, 32, 4096]) {
      expect(runChat(fixture('simple-turn'), reqBody, size)).toEqual({
        ...turn,
        startedAt: expect.any(Number),
        completedAt: expect.any(Number),
      });
    }
  });

  it('reports gen_ai.provider.name=mistral_ai and harness.name=mistral_web', () => {
    const envelope = JSON.stringify(turnToEnvelope(turn, 'full'));
    expect(envelope).toContain('"key":"gen_ai.provider.name","value":{"stringValue":"mistral_ai"}');
    expect(envelope).toContain('"key":"beacon.harness.name","value":{"stringValue":"mistral_web"}');
  });
});

describe('mistral adapter: new-chat correlation and multi-turn', () => {
  it('correlates prompt from message.newChat with subsequent /api/chat mode=start', () => {
    const newChat = mistralAdapter.createParser('req-newchat');
    newChat.onRequest(
      NEW_CHAT_URL,
      'POST',
      JSON.stringify({
        0: {
          json: {
            content: [{ type: 'text', text: 'What is the capital of France?' }],
            files: [],
            features: [],
          },
        },
      }),
    );
    newChat.onChunk(
      JSON.stringify([
        {
          result: {
            data: {
              json: {
                chatId: '00000000-0000-4000-8000-000000000010',
                messages: { id: 'user-msg-1', role: 'user' },
              },
            },
          },
        },
      ]),
    );
    newChat.onDone();
    expect(newChat.getTurn()).toBeNull();

    const first = runChat(
      fixture('simple-turn'),
      JSON.stringify({
        chatId: '00000000-0000-4000-8000-000000000010',
        mode: 'start',
        shouldUseMessagePatch: true,
      }),
    )!;
    expect(first.promptText).toBe('What is the capital of France?');
    expect(first.responseText).toBe('Paris is the capital of France.');

    const second = runChat(
      fixture('followup-turn'),
      JSON.stringify({
        chatId: '00000000-0000-4000-8000-000000000010',
        mode: 'append',
        messageInput: 'What river flows through it?',
      }),
    )!;
    expect(second.sessionId).toBe(first.sessionId);
    expect(second.turnId).not.toBe(first.turnId);
    expect(second.promptText).toBe('What river flows through it?');
    expect(second.responseText).toBe('The Seine flows through Paris.');
  });
});

describe('mistral adapter: aborted, error, multi-byte, and unknown shapes', () => {
  it('marks an aborted stream as partial (no completedAt)', () => {
    const turn = runChat(
      fixture('aborted'),
      JSON.stringify({ chatId: '00000000-0000-4000-8000-000000000020', messageInput: 'Write a poem' }),
    )!;
    expect(turn.responseText).toBe('Partial reply before disconnect');
    expect(turn.completedAt).toBeUndefined();
  });

  it('handles an error stream without throwing and leaves completedAt unset', () => {
    const turn = runChat(
      fixture('error'),
      JSON.stringify({ chatId: '00000000-0000-4000-8000-000000000030', messageInput: 'Trigger error' }),
    )!;
    expect(turn.promptText).toBe('Trigger error');
    expect(turn.responseText).toBe('');
    expect(turn.completedAt).toBeUndefined();
  });

  it('preserves multi-byte UTF-8 text across chunk boundaries', () => {
    const turn = runChat(
      fixture('multi-byte'),
      JSON.stringify({ chatId: '00000000-0000-4000-8000-000000000040', messageInput: 'Say hi' }),
      3,
    )!;
    expect(turn.responseText).toBe('Bonjour — café, 日本語, et 🚀 voilà!');
    expect(turn.completedAt).toBeTypeOf('number');
  });

  it('degrades gracefully on malformed frames without throwing', () => {
    const turn = runChat(
      'not-a-frame\n15:{broken-json\n99:{"json":{"unknown":true}}\n',
      '{not-json',
    );
    expect(turn).toBeNull();
  });

  it('records named tool calls only when present in the stream', () => {
    const stream = [
      '15:{"json":{"type":"message","messageId":"m-tool","patches":[{"op":"replace","path":"/","value":{"role":"assistant","id":"m-tool","chatId":"c-tool"}}]}}',
      '15:{"json":{"type":"message","messageId":"m-tool","patches":[{"op":"replace","path":"/contentChunks","value":[{"type":"tool_call","id":"tc-1","name":"web_search","arguments":{"query":"mistral"}},{"type":"text","text":"Found it."}]}]}}',
      '15:{"json":{"type":"message","messageId":"m-tool","patches":[{"op":"replace","path":"/generationStatus","value":"success"}]}}',
    ].join('\n');
    const turn = runChat(stream, JSON.stringify({ chatId: 'c-tool', messageInput: 'Search mistral' }))!;
    expect(turn.responseText).toBe('Found it.');
    expect(turn.toolCalls).toEqual([
      { id: 'tc-1', name: 'web_search', arguments: { query: 'mistral' } },
    ]);
  });

  it('parses channel-3 JSON message frames instead of treating prefix 3 as an error', () => {
    const stream = [
      '3:{"json":{"type":"message","messageId":"m-3","patches":[{"op":"replace","path":"/","value":{"role":"assistant","id":"m-3","chatId":"c-3"}}]}}',
      '3:{"json":{"type":"message","messageId":"m-3","patches":[{"op":"replace","path":"/contentChunks","value":[{"type":"text","text":"Prefix 3 works."}]}]}}',
      '3:{"json":{"type":"message","messageId":"m-3","patches":[{"op":"replace","path":"/generationStatus","value":"success"}]}}',
    ].join('\n');
    const turn = runChat(stream, JSON.stringify({ chatId: 'c-3', messageInput: 'Hello' }))!;
    expect(turn.responseText).toBe('Prefix 3 works.');
    expect(turn.completedAt).toBeTypeOf('number');
  });

  it('keeps assistant text when root patch value.id differs from frame messageId', () => {
    const stream = [
      '15:{"json":{"type":"message","messageId":"frame-1","patches":[{"op":"replace","path":"/","value":{"role":"assistant","id":"msg-99","chatId":"c-id"}}]}}',
      '15:{"json":{"type":"message","messageId":"frame-1","patches":[{"op":"replace","path":"/contentChunks","value":[{"type":"text","text":"Matched."}]}]}}',
      '15:{"json":{"type":"message","messageId":"frame-1","patches":[{"op":"replace","path":"/generationStatus","value":"success"}]}}',
    ].join('\n');
    const turn = runChat(stream, JSON.stringify({ chatId: 'c-id', messageInput: 'Hi' }))!;
    expect(turn.responseText).toBe('Matched.');
    expect(turn.completedAt).toBeTypeOf('number');
  });

  it('correlates first prompt across batched tRPC message.newChat requests and >256 KiB responses', () => {
    const url = 'https://chat.mistral.ai/api/trpc/user.me,message.newChat?batch=1';
    expect(mistralAdapter.matchesRequest(url, 'POST')).toBe(true);
    const p1 = mistralAdapter.createParser('req-batch');
    p1.onRequest(
      url,
      'POST',
      JSON.stringify({
        '0': { json: {} },
        '1': { json: { content: [{ type: 'text', text: 'Batched opening prompt' }] } },
      }),
    );
    p1.onChunk(
      JSON.stringify([
        { result: { data: { json: { ok: true } } } },
        { result: { data: { json: { chatId: 'c-batch', padding: 'x'.repeat(300_000) } } } },
      ]),
    );
    p1.onDone();
    const stream = [
      '15:{"json":{"type":"message","messageId":"m-b","patches":[{"op":"replace","path":"/","value":{"role":"assistant","id":"m-b","chatId":"c-batch"}}]}}',
      '15:{"json":{"type":"message","messageId":"m-b","patches":[{"op":"replace","path":"/contentChunks","value":[{"type":"text","text":"Batched reply"}]}]}}',
      '15:{"json":{"type":"message","messageId":"m-b","patches":[{"op":"replace","path":"/generationStatus","value":"success"}]}}',
    ].join('\n');
    const turn = runChat(stream, JSON.stringify({ chatId: 'c-batch', mode: 'start' }))!;
    expect(turn.promptText).toBe('Batched opening prompt');
    expect(turn.responseText).toBe('Batched reply');
  });
});

describe('mistral adapter: privacy', () => {
  it('never leaks anonymous identifiers, tokens, cookies, emails or raw request fields into emitted turns', () => {
    const secrets = [
      'anon-secret-id-9876543210',
      'csrf-token-super-secret',
      'bearer-jwt-secret-value',
      'alice@example.eu',
      'org-secret-id-42',
    ];
    const reqBody = JSON.stringify({
      chatId: '00000000-0000-4000-8000-000000000010',
      mode: 'append',
      messageInput: 'What is the capital of France?',
      stableAnonymousIdentifier: secrets[0],
      csrfToken: secrets[1],
      authorization: secrets[2],
      email: secrets[3],
      organizationId: secrets[4],
      clientPromptData: { currentDate: '2026-12-30', userTimezone: 'Europe/Paris' },
    });
    const turn = runChat(fixture('simple-turn'), reqBody)!;
    const serializedTurn = JSON.stringify(turn);
    const serializedEnvelope = JSON.stringify(turnToEnvelope(turn, 'full'));
    for (const secret of secrets) {
      expect(serializedTurn).not.toContain(secret);
      expect(serializedEnvelope).not.toContain(secret);
    }
    expect(serializedTurn).not.toContain('Europe/Paris');
  });
});
