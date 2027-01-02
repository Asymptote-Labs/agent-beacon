import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { deepseekAdapter } from '../../src/adapters/deepseek.js';
import { looksLikeChatRequest } from '../../src/adapters/adapter.js';
import { normalizeTurn } from '../../src/shared/normalize.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const fixture = (name: string) =>
  readFileSync(path.join(__dirname, '..', '..', 'fixtures', 'deepseek', `${name}.sse`), 'utf8');

const COMPLETION_URL = 'https://chat.deepseek.com/api/v0/chat/completion';
const SESSION_ID = '00000000-0000-4000-8000-000000000101';

function requestBody(prompt: string, extra: Record<string, unknown> = {}): string {
  return JSON.stringify({
    chat_session_id: SESSION_ID,
    parent_message_id: null,
    prompt,
    ref_file_ids: [],
    thinking_enabled: false,
    search_enabled: false,
    ...extra,
  });
}

function runFixture(name: string, prompt: string, chunkSize = 11, extraBody: Record<string, unknown> = {}) {
  const parser = deepseekAdapter.createParser('req-deepseek-0001');
  parser.onRequest(COMPLETION_URL, 'POST', requestBody(prompt, extraBody));
  const body = fixture(name);
  for (let i = 0; i < body.length; i += chunkSize) {
    parser.onChunk(body.slice(i, i + chunkSize));
  }
  parser.onDone();
  return parser.getTurn();
}

describe('deepseek adapter — request matching', () => {
  it('reads only chat.deepseek.com pages', () => {
    expect(deepseekAdapter.matchesHost('chat.deepseek.com')).toBe(true);
    expect(deepseekAdapter.matchesHost('deepseek.com')).toBe(false);
    expect(deepseekAdapter.matchesHost('api.deepseek.com')).toBe(false);
    expect(deepseekAdapter.matchesHost('platform.deepseek.com')).toBe(false);
  });

  it('matches only POST /api/v0/chat/completion', () => {
    expect(deepseekAdapter.matchesRequest(COMPLETION_URL, 'POST')).toBe(true);
    expect(deepseekAdapter.matchesRequest('/api/v0/chat/completion', 'POST')).toBe(true);
    expect(deepseekAdapter.matchesRequest(`${COMPLETION_URL}?foo=1`, 'POST')).toBe(true);
    expect(deepseekAdapter.matchesRequest(COMPLETION_URL, 'GET')).toBe(false);
    expect(deepseekAdapter.matchesRequest('https://chat.deepseek.com/api/v0/chat/history_messages', 'GET')).toBe(false);
    expect(deepseekAdapter.matchesRequest('https://chat.deepseek.com/api/v0/chat_session/create', 'POST')).toBe(false);
  });

  it('is matched by looksLikeChatRequest', () => {
    expect(looksLikeChatRequest(COMPLETION_URL)).toBe(true);
  });
});

describe('deepseek adapter — simple and multi-turn fixtures', () => {
  it('parses simple-turn with fragment append, shorthand deltas, and close', () => {
    const turn = runFixture('simple-turn', 'What is the capital of France?')!;
    expect(turn).not.toBeNull();
    expect(turn.site).toBe('deepseek_web');
    expect(turn.sessionId).toBe(SESSION_ID);
    expect(turn.turnId).toBe(`${SESSION_ID}:2`);
    expect(turn.promptText).toBe('What is the capital of France?');
    expect(turn.responseText).toBe('The capital of France is Paris.');
    expect(turn.responseModel).toBe('deepseek-chat');
    expect(turn.completedAt).toBeTypeOf('number');
    expect(turn.usage).toBeUndefined();
    expect(turn.toolCalls).toEqual([]);
  });

  it('normalizes with provider deepseek and harness deepseek_web', () => {
    const turn = runFixture('simple-turn', 'What is the capital of France?')!;
    const envelope = JSON.stringify(normalizeTurn(turn, 'full'));
    expect(envelope).toContain('"key":"beacon.harness.name","value":{"stringValue":"deepseek_web"}');
    expect(envelope).toContain('"key":"gen_ai.provider.name","value":{"stringValue":"deepseek"}');
    expect(envelope).toContain('"key":"beacon.origin","value":{"stringValue":"browser-extension"}');
  });

  it('correlates a follow-up turn in the same session with a distinct turnId', () => {
    const first = runFixture('simple-turn', 'What is the capital of France?')!;
    const second = runFixture('followup-turn', 'What river is it on?', 13, { parent_message_id: 2 })!;
    expect(first.sessionId).toBe(SESSION_ID);
    expect(second.sessionId).toBe(SESSION_ID);
    expect(first.turnId).not.toBe(second.turnId);
    expect(second.turnId).toBe(`${SESSION_ID}:4`);
    expect(second.responseText).toBe('Paris is on the Seine river.');
  });
});

describe('deepseek adapter — continue and resume_stream', () => {
  function runAt(url: string, body: string, reqId: string) {
    const parser = deepseekAdapter.createParser(reqId);
    parser.onRequest(url, 'POST', body);
    parser.onChunk(fixture('simple-turn'));
    parser.onDone();
    return parser.getTurn()!;
  }

  it('gives a continuation that repeats the message id its own turn id', () => {
    const original = runAt(COMPLETION_URL, requestBody('What is the capital of France?'), 'req-a');
    const resumeBody = JSON.stringify({ chat_session_id: SESSION_ID, message_id: 2 });
    for (const endpoint of ['continue', 'resume_stream']) {
      const cont = runAt(`https://chat.deepseek.com/api/v0/chat/${endpoint}`, resumeBody, `req-${endpoint}`);
      expect(cont.sessionId).toBe(SESSION_ID);
      expect(cont.turnId).toBe(`${SESSION_ID}:2creq-${endpoint}`);
      expect(cont.turnId).not.toBe(original.turnId);
      expect(cont.responseText).toBe('The capital of France is Paris.');
    }
    expect(original.turnId).toBe(`${SESSION_ID}:2`);
  });

  it('keys regenerate and edit_message by message id, like completion', () => {
    const turn = runAt('/api/v0/chat/regenerate', requestBody('What is the capital of France?'), 'req-r');
    expect(turn.turnId).toBe(`${SESSION_ID}:2`);
    expect(deepseekAdapter.matchesRequest('/api/v0/chat/continue', 'POST')).toBe(true);
    expect(deepseekAdapter.matchesRequest('/api/v0/chat/resume_stream', 'POST')).toBe(true);
  });
});

describe('deepseek adapter — DeepThink, multi-byte, aborted, and error', () => {
  it('excludes THINK and SEARCH fragments from responseText', () => {
    const turn = runFixture('thinking-turn', 'What is 17 * 19?', 9, {
      thinking_enabled: true,
      search_enabled: true,
    })!;
    expect(turn.responseText).toBe('17 × 19 = 323.');
    expect(turn.responseText).not.toContain('Let me check');
    expect(turn.responseText).not.toContain('search query result');
    expect(turn.responseModel).toBe('deepseek-reasoner');
    expect(turn.completedAt).toBeTypeOf('number');
  });

  it('handles multi-byte UTF-8 replies split across arbitrary chunks', () => {
    const turn = runFixture('multi-byte', 'Say hello in multiple languages', 5)!;
    expect(turn.responseText).toBe('你好，世界！ Café naïve — 日本語テスト。');
    expect(turn.completedAt).toBeTypeOf('number');
  });

  it('records an aborted stream as a partial turn with completedAt unset', () => {
    const turn = runFixture('aborted', 'Tell me a story')!;
    expect(turn.responseText).toBe('Partial reply before disconnect');
    expect(turn.completedAt).toBeUndefined();
  });

  it('degrades gracefully on error frames without throwing', () => {
    const turn = runFixture('error', 'Hello?')!;
    expect(turn.promptText).toBe('Hello?');
    expect(turn.responseText).toBe('');
    expect(turn.completedAt).toBeUndefined();
  });

  it('supports flat response/content and ignores response/thinking_content', () => {
    const parser = deepseekAdapter.createParser('req-flat-0001');
    parser.onRequest(COMPLETION_URL, 'POST', requestBody('Ping'));
    parser.onChunk(
      [
        'event: ready\ndata: {"request_message_id":10,"response_message_id":11}\n\n',
        'data: {"p":"response/thinking_content","o":"APPEND","v":"internal thought"}\n\n',
        'data: {"p":"response/content","o":"APPEND","v":"Pong"}\n\n',
        'data: {"v":"!"}\n\n',
        'data: {"p":"response/status","o":"SET","v":"FINISHED"}\n\n',
      ].join(''),
    );
    parser.onDone();
    const turn = parser.getTurn()!;
    expect(turn.responseText).toBe('Pong!');
    expect(turn.responseText).not.toContain('internal thought');
    expect(turn.completedAt).toBeTypeOf('number');
  });

  it('ignores malformed JSON, unknown paths, and prototype-pollution paths', () => {
    const parser = deepseekAdapter.createParser('req-bad-0001');
    parser.onRequest(COMPLETION_URL, 'POST', 'not json');
    parser.onChunk(
      [
        'data: {broken\n\n',
        'data: {"p":"__proto__/polluted","o":"SET","v":"yes"}\n\n',
        'data: {"p":"response/constructor/prototype","o":"SET","v":"yes"}\n\n',
        'data: {"p":"response/unknown_field","o":"SET","v":123}\n\n',
      ].join(''),
    );
    parser.onDone();
    expect(parser.getTurn()).toBeNull();
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
  });
});

describe('deepseek adapter — privacy (never leaks tokens or credentials)', () => {
  it('never copies auth tokens, PoW tokens, cookies, or unknown request fields into the turn', () => {
    const pow = 'POW-SECRET-TOKEN-VALUE';
    const bearer = 'BEARER-SECRET-TOKEN-VALUE';
    const cookie = 'DS-SESSION-COOKIE-VALUE';
    const turn = runFixture('simple-turn', 'What is the capital of France?', 17, {
      'x-ds-pow-response': pow,
      authorization: `Bearer ${bearer}`,
      cookie,
      token: bearer,
      account_email: 'person@example.com',
    })!;
    const serialized = JSON.stringify(turn) + JSON.stringify(normalizeTurn(turn, 'full'));
    expect(serialized).not.toContain(pow);
    expect(serialized).not.toContain(bearer);
    expect(serialized).not.toContain(cookie);
    expect(serialized).not.toContain('person@example.com');
  });

  it('honors metadata retention by stripping prompt and answer text', () => {
    const turn = runFixture('simple-turn', 'Sensitive prompt text')!;
    const envelope = JSON.stringify(normalizeTurn(turn, 'metadata'));
    expect(envelope).not.toContain('Sensitive prompt text');
    expect(envelope).not.toContain('The capital of France is Paris.');
  });
});
