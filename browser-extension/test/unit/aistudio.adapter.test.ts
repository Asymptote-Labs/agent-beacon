import { beforeEach, describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  aiStudioAdapter,
  forgetUnsavedChat,
  resetUnsavedChats,
  useAiStudioStateStore,
} from '../../src/adapters/aistudio.js';
import { adapterForHost, looksLikeChatRequest } from '../../src/adapters/adapter.js';
import { Assembler } from '../../src/background/assembler.js';
import { normalizeTurn } from '../../src/shared/normalize.js';
import type { ChatTurn } from '../../src/shared/types.js';

const fixtures = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', '..', 'fixtures', 'aistudio');
const fixture = (name: string): string => readFileSync(path.join(fixtures, `${name}.sse`), 'utf8');

const SERVICE =
  'https://alkalimakersuite-pa.clients6.google.com/$rpc/google.internal.alkali.applications.makersuite.v1.MakerSuiteService/';
const URL_ = `${SERVICE}GenerateContent`;
const SAVED = '/prompts/1FixturePromptId';

type Content = [unknown[], string];
const user = (text: string): Content => [[[null, text]], 'user'];

function body(contents: Content[], system?: string): string {
  const request: unknown[] = new Array(14).fill(null);
  request[0] = 'models/gemini-3.8-flash';
  request[1] = contents;
  request[4] = '!FIXTURE-WAA-PROOF';
  if (system) request[5] = [[[null, system]], 'user'];
  request[11] = 'v1_FIXTURE-SESSION-TOKEN';
  return JSON.stringify(request);
}

function parse(
  response: string,
  opts: { request?: string | null; path?: string; tabId?: number; reqId?: string; size?: number } = {},
): ChatTurn | null {
  const parser = aiStudioAdapter.createParser(opts.reqId ?? 'req', { tabId: opts.tabId ?? 1, path: opts.path ?? SAVED });
  parser.onRequest(URL_, 'POST', opts.request === undefined ? body([user('What is the capital of France?')]) : opts.request);
  const size = opts.size ?? (response.length || 1);
  for (let i = 0; i < response.length; i += size) parser.onChunk(response.slice(i, i + size));
  parser.onDone();
  return parser.getTurn();
}

beforeEach(resetUnsavedChats);

describe('request matching', () => {
  it('takes only the generation call, from the AI Studio page', () => {
    expect(adapterForHost('aistudio.google.com')).toBe(aiStudioAdapter);
    expect(aiStudioAdapter.matchesHost('gemini.google.com')).toBe(false);
    for (const url of [URL_, `${URL_}?alt=json`]) {
      expect(looksLikeChatRequest(url)).toBe(true);
      expect(aiStudioAdapter.matchesRequest(url, 'POST')).toBe(true);
    }
    expect(aiStudioAdapter.matchesRequest(URL_, 'GET')).toBe(false);
    expect(aiStudioAdapter.matchesRequest(URL_.replace('google.com/', 'google.com.evil.test/'), 'POST')).toBe(false);
    for (const rpc of ['CountTokens', 'ListPrompts', 'UpdatePrompt', 'ResolveDriveResource', 'GenerateContentFoo']) {
      expect(looksLikeChatRequest(SERVICE + rpc)).toBe(false);
      expect(aiStudioAdapter.matchesRequest(SERVICE + rpc, 'POST')).toBe(false);
    }
  });
});

describe('AI Studio turns', () => {
  it('records the prompt, answer, model and usage, without thoughts', () => {
    expect(parse(fixture('simple-turn'))).toMatchObject({
      site: 'ai_studio_web',
      sessionId: '1FixturePromptId',
      turnId: '1FixturePromptId:rreq',
      requestModel: 'gemini-3.8-flash',
      promptText: 'What is the capital of France?',
      responseText: 'The capital of France is Paris.',
      toolCalls: [],
      // 41 prompt tokens, 30 of them cached; 8 answer and 22 thought tokens; 71 in total.
      usage: { inputTokens: 11, cacheReadInputTokens: 30, outputTokens: 30 },
      completedAt: expect.any(Number),
    });
  });

  it('reads the same turn however the stream is split', () => {
    for (const name of ['simple-turn', 'multi-byte']) {
      const whole = parse(fixture(name))!;
      for (let size = 1; size <= 40; size++) {
        const split = parse(fixture(name), { size })!;
        expect([split.responseText, split.usage]).toEqual([whole.responseText, whole.usage]);
      }
    }
    expect(parse(fixture('multi-byte'))!.responseText).toBe('こんにちは 👋🏽 "[quoted], \\ ]"\n— café');
  });

  it('skips an anti-XSSI prefix', () => {
    expect(parse(`)]}'\n${fixture('simple-turn')}`)!.responseText).toBe('The capital of France is Paris.');
  });

  it('records only the newest prompt of a follow-up, and the system instruction as its own message', () => {
    const history: Content[] = [user('What is the capital of France?'), [[[null, 'Paris.']], 'model'], user('What river is it on?')];
    const turn = parse(fixture('followup-turn'), { request: body(history, 'Answer briefly.') })!;
    expect(turn.promptText).toBe('What river is it on?');
    expect(turn.inputMessages).toEqual([
      { role: 'system', text: 'Answer briefly.' },
      { role: 'user', text: 'What river is it on?' },
    ]);
    expect(turn.responseText).toBe('The Seine.');
    expect(turn.usage).toEqual({ inputTokens: 60, outputTokens: 3 });
  });

  it('keeps an aborted answer as a partial turn, and a refused request as its prompt', () => {
    const aborted = parse(fixture('aborted'))!;
    expect(aborted.responseText).toBe('The capital of');
    expect(aborted.completedAt).toBeUndefined();
    const error = parse(fixture('error'))!;
    expect(error).toMatchObject({ promptText: 'What is the capital of France?', responseText: '', usage: {} });
    expect(error.completedAt).toBeUndefined();
  });

  it('counts tool-use prompt tokens as input and derives an omitted answer count from the total', () => {
    const usage = (counts: string) => parse(`[[[[[[[[null,"x"]],"model"],1]],null,${counts}]]]`)!.usage;
    expect(usage('[100,20,175,,,,,5,,50]')).toEqual({ inputTokens: 105, outputTokens: 70 });
    expect(usage('[100,,150,,,,,,,50]')).toEqual({ inputTokens: 100, outputTokens: 50 });
    expect(usage('["100",-1]')).toEqual({});
  });

  it('keeps one of two interleaved generations', () => {
    const frame = (text: string, id: string) => [[[[[[null, text]], 'model']]], null, null, null, [id, 0]];
    const frames = [frame('A1', 'a'), frame('B1', 'b'), frame(' A2', 'a'), frame(' B2', 'b')];
    expect(parse(JSON.stringify([frames]))!.responseText).toBe('A1 A2');
  });

  it('reads frames whose content sits at frame[0], with no candidate or finish code', () => {
    const whole = parse(fixture('shallow-turn'))!;
    expect(whole).toMatchObject({
      promptText: 'What is the capital of France?',
      responseText: 'The capital of France is Paris.',
      usage: { inputTokens: 11, cacheReadInputTokens: 30, outputTokens: 30 },
      completedAt: expect.any(Number),
    });
    for (let size = 1; size <= 40; size++) {
      const split = parse(fixture('shallow-turn'), { size })!;
      expect([split.responseText, split.usage, typeof split.completedAt]).toEqual([
        whole.responseText,
        whole.usage,
        'number',
      ]);
    }
    // Cut off before the document closed: a partial turn, never completed.
    const body = fixture('shallow-turn');
    const cut = parse(body.slice(0, body.indexOf(' is Paris.')))!;
    expect(cut.responseText).toBe('The capital of France');
    expect(cut.completedAt).toBeUndefined();
    // A document that closes with an error status after its frames is not a completed reply.
    const frames = body.slice(body.indexOf('[') + 1, body.lastIndexOf(']'));
    const refused = parse(`[${frames},[7,"RESOURCE_EXHAUSTED"]]`)!;
    expect(refused.responseText).toBe('The capital of France is Paris.');
    expect(refused.completedAt).toBeUndefined();
    const nullStatus = parse(`[${frames},null]`)!;
    expect(nullStatus.completedAt).toEqual(expect.any(Number));
  });

  it('never throws on a shape it does not know', () => {
    const responses = ['', 'null', '<html>', '[]', '[[]]', '[[[]]]', '[[1,"a",{"b":[1]}]]', '[[[[[[[5]]]]]]]', ']]]', '[[[,,,]]]'];
    for (const response of responses) expect(parse(response)!.responseText).toBe('');
    for (const request of [null, '', '{}', '[]', '[1,2]', '[null,[[]]]', '[null,[[null,"user"]]]']) {
      expect(parse(fixture('simple-turn'), { request })!.responseText).toBe('The capital of France is Paris.');
      expect(parse('', { request })).toBeNull();
    }
  });

  it('never copies the proof, session token or thought signature into a record', () => {
    const turn = parse(fixture('simple-turn'))!;
    const records = JSON.stringify([turn, normalizeTurn(turn, 'full')]);
    expect(records).toContain('Paris');
    expect(records).not.toContain('FIXTURE-');
    expect(records).not.toContain('Recalling geography');
  });
});

describe('session ids', () => {
  const first = body([user('one')]);
  const second = body([user('one'), [[[null, '1']], 'model'], user('two')]);
  const session = (request: string, path: string, reqId: string, tabId = 1) =>
    parse(fixture('simple-turn'), { request, path, reqId, tabId })!.sessionId;

  it('uses the prompt id in the page URL, also under an account path', () => {
    expect(session(first, SAVED, 'a')).toBe('1FixturePromptId');
    expect(session(second, '/u/1/prompts/1FixturePromptId', 'b')).toBe('1FixturePromptId');
  });

  it('keeps an unsaved chat in one session per tab, and starts another for a new chat', () => {
    const chat = session(first, '/prompts/new_chat', 'a');
    expect(session(second, '/prompts/new_chat', 'b')).toBe(chat);
    expect(session(second, '/prompts/new_chat', 'c', 2)).not.toBe(chat);
    expect(session(first, '/prompts/new_chat', 'd')).not.toBe(chat);
  });

  it('gets the page path through the assembler', () => {
    const assembler = new Assembler();
    const send = (event: Parameters<Assembler['handle']>[2]) => assembler.handle('aistudio.google.com', 7, event, SAVED);
    send({ kind: 'request', reqId: 'r', url: URL_, method: 'POST', body: first });
    send({ kind: 'chunk', reqId: 'r', chunk: fixture('simple-turn') });
    expect(send({ kind: 'done', reqId: 'r' })).toMatchObject([{ site: 'ai_studio_web', sessionId: '1FixturePromptId' }]);
  });
});

describe('unsaved chats across a worker restart', () => {
  const first = body([user('one')]);
  const second = body([user('one'), [[[null, '1']], 'model'], user('two')]);

  function memoryStore() {
    let saved: [number, string][] | undefined;
    return {
      load: async () => (saved ? JSON.parse(JSON.stringify(saved)) : undefined),
      save: (state: [number, string][]) => {
        saved = JSON.parse(JSON.stringify(state));
      },
      get saved() {
        return saved;
      },
    };
  }

  it('keeps a follow-up in its chat when the worker restarted between turns', async () => {
    const store = memoryStore();
    await useAiStudioStateStore(store);
    const chat = parse(fixture('simple-turn'), { request: first, path: '/prompts/new_chat', reqId: 'a', tabId: 3 })!.sessionId;
    expect(store.saved).toEqual([[3, chat]]);

    // A restarted worker starts empty, and the follow-up's request can arrive before the
    // stored ids have loaded.
    resetUnsavedChats();
    const parser = aiStudioAdapter.createParser('b', { tabId: 3, path: '/prompts/new_chat' });
    parser.onRequest(URL_, 'POST', second);
    await useAiStudioStateStore(store);
    parser.onChunk(fixture('followup-turn'));
    parser.onDone();
    expect(parser.getTurn()!.sessionId).toBe(chat);
  });

  it('forgets a closed tab, and ignores stored entries it did not write', async () => {
    const store = memoryStore();
    await useAiStudioStateStore(store);
    const chat = parse(fixture('simple-turn'), { request: first, path: '/prompts/new_chat', reqId: 'a', tabId: 4 })!.sessionId;
    forgetUnsavedChat(4);
    expect(store.saved).toEqual([]);
    expect(parse(fixture('simple-turn'), { request: second, path: '/prompts/new_chat', reqId: 'b', tabId: 4 })!.sessionId).not.toBe(chat);

    resetUnsavedChats();
    await useAiStudioStateStore({
      load: async () => [[5, 'aistudio-unsaved-x'], [6, 'someone-else'], ['7', 'aistudio-unsaved-y'], 'junk'],
      save: () => undefined,
    });
    const session = (tabId: number) =>
      parse(fixture('simple-turn'), { request: second, path: '/prompts/new_chat', reqId: `r${tabId}`, tabId })!.sessionId;
    expect(session(5)).toBe('aistudio-unsaved-x');
    expect(session(6)).toBe('aistudio-unsaved-r6');
    expect(session(7)).toBe('aistudio-unsaved-r7');
  });

  it('keeps working when the store fails to load or save', async () => {
    await useAiStudioStateStore({
      load: async () => {
        throw new Error('no session storage');
      },
      save: () => {
        throw new Error('quota');
      },
    });
    const a = parse(fixture('simple-turn'), { request: first, path: '/prompts/new_chat', reqId: 'a', tabId: 8 })!.sessionId;
    expect(parse(fixture('simple-turn'), { request: second, path: '/prompts/new_chat', reqId: 'b', tabId: 8 })!.sessionId).toBe(a);
  });
});
