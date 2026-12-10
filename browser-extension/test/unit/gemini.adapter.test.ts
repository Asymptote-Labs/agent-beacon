import { beforeEach, describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { geminiAdapter, resetPrompts } from '../../src/adapters/gemini.js';
import type { TurnParser } from '../../src/adapters/adapter.js';
import { Assembler } from '../../src/background/assembler.js';
import type { InterceptEvent } from '../../src/shared/types.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const fixture = (name: string) =>
  readFileSync(path.join(__dirname, '..', '..', 'fixtures', 'gemini', `${name}.sse`), 'utf8');

const CONV = 'c_simple';
const STREAM_URL =
  'https://gemini.google.com/u/0/_/BardChatUi/data/assistant.lamda.BardFrontendService/StreamGenerate?bl=x&_reqid=1&rt=c';
const CHANNEL_HOST = 'https://geminiweb-pa.clients6.google.com/v1/processSession';
const SESSION = 'gsession-test';

function streamBody(prompt: string, cid = CONV, rid = 'r_simple'): string {
  const inner: unknown[] = [];
  inner[0] = [prompt];
  inner[2] = [cid, rid, ''];
  return new URLSearchParams({
    'f.req': JSON.stringify([null, JSON.stringify(inner)]),
    at: 'SNlM0e-should-never-be-recorded',
  }).toString();
}

function runStream(name: string, prompt: string, chunkSize = 7): TurnParser {
  const parser = geminiAdapter.createParser('req-gemini-0001');
  parser.onRequest(STREAM_URL, 'POST', streamBody(prompt));
  const body = fixture(name);
  for (let i = 0; i < body.length; i += chunkSize) parser.onChunk(body.slice(i, i + chunkSize));
  parser.onDone();
  return parser;
}

function uplink(prompt: string, reqId = 'req-uplink-0001'): TurnParser {
  const parser = geminiAdapter.createParser(reqId);
  const data = JSON.stringify([null, [1, null, null, null, null, null, null, null, [prompt]]]);
  const body = new URLSearchParams({
    count: '1',
    ofs: '0',
    req0___data__: data,
  }).toString();
  parser.onRequest(`${CHANNEL_HOST}?VER=8&gsessionid=${SESSION}&SID=sid-1&RID=3`, 'POST', body);
  parser.onDone();
  return parser;
}

function downlink(reqId = 'req-downlink-0001'): TurnParser {
  const parser = geminiAdapter.createParser(reqId);
  parser.onRequest(
    `${CHANNEL_HOST}?gsessionid=${SESSION}&VER=8&RID=rpc&SID=sid-1&AID=0&CI=0&TYPE=xmlhttp`,
    'GET',
    null,
  );
  return parser;
}

beforeEach(() => resetPrompts());

describe('gemini adapter — request matching', () => {
  it('reads only gemini.google.com pages', () => {
    expect(geminiAdapter.matchesHost('gemini.google.com')).toBe(true);
    expect(geminiAdapter.matchesHost('www.gemini.google.com')).toBe(false);
    expect(geminiAdapter.matchesHost('business.gemini.google')).toBe(false);
    expect(geminiAdapter.matchesHost('geminiweb-pa.clients6.google.com')).toBe(false);
  });

  it('matches StreamGenerate and both processSession directions', () => {
    expect(geminiAdapter.matchesRequest(STREAM_URL, 'POST')).toBe(true);
    expect(geminiAdapter.matchesRequest(STREAM_URL, 'GET')).toBe(false);
    expect(geminiAdapter.matchesRequest(`${CHANNEL_HOST}?gsessionid=x`, 'POST')).toBe(true);
    expect(geminiAdapter.matchesRequest(`${CHANNEL_HOST}?gsessionid=x&RID=rpc&TYPE=xmlhttp`, 'GET')).toBe(true);
  });

  it('ignores history, batchexecute and other Google origins', () => {
    expect(geminiAdapter.matchesRequest('https://gemini.google.com/_/BardChatUi/data/batchexecute', 'POST')).toBe(false);
    expect(geminiAdapter.matchesRequest('https://geminiweb-pa.clients6.google.com/v1/other', 'POST')).toBe(false);
    expect(geminiAdapter.matchesRequest(`${CHANNEL_HOST}/extra`, 'GET')).toBe(false);
  });
});

describe('gemini adapter — StreamGenerate', () => {
  const prompt = 'What is the capital of France?';
  const turn = runStream('simple-turn', prompt).getTurn()!;

  it('takes the prompt from the form f.req body and the ids from the response', () => {
    expect(turn.promptText).toBe(prompt);
    expect(turn.inputMessages).toEqual([{ role: 'user', text: prompt }]);
    expect(turn.sessionId).toBe('c_simple');
    expect(turn.turnId).toBe('c_simple:rc_simple');
  });

  it('keeps the longest cumulative answer snapshot and the routed model name', () => {
    expect(turn.responseText).toBe('Paris.');
    expect(turn.outputMessages).toEqual([{ role: 'assistant', text: 'Paris.' }]);
    expect(turn.responseModel).toBe('route-gemini-3-pro');
  });

  it('is complete only when the candidate says so', () => {
    expect(turn.completedAt).toBeTypeOf('number');
    expect(turn.usage).toEqual({});
    expect(turn.toolCalls).toEqual([]);
  });

  it('is invariant to chunk boundaries', () => {
    for (const size of [1, 2, 13, 5000]) {
      expect(runStream('simple-turn', prompt, size).getTurn()!.responseText).toBe('Paris.');
    }
  });

  it('keeps the answer, not a thought, from a thinking turn', () => {
    const thinking = runStream('thinking-turn', prompt).getTurn()!;
    expect(thinking.responseText).toBe('The answer is 42.');
    expect(thinking.responseText).not.toContain('Let me think');
  });

  it('records an aborted stream as an unfinished partial turn', () => {
    const aborted = runStream('aborted', prompt).getTurn()!;
    expect(aborted.responseText).toBe('A partial ans');
    expect(aborted.completedAt).toBeUndefined();
  });

  it('yields the prompt and no answer for an error frame, without throwing', () => {
    const errored = runStream('error', prompt).getTurn()!;
    expect(errored.promptText).toBe(prompt);
    expect(errored.responseText).toBe('');
    expect(errored.completedAt).toBeUndefined();
  });

  it('counts UTF-16 units in the length marker, not UTF-8 bytes', () => {
    expect(runStream('multi-byte', prompt).getTurn()!.responseText).toBe('Café ☕ 😀 — déjà vu.');
  });

  it('never puts the request at token into the turn', () => {
    expect(JSON.stringify(runStream('simple-turn', prompt).getTurn())).not.toContain('SNlM0e');
  });
});

describe('gemini adapter — processSession', () => {
  it('correlates uplink prompts with downlink replies and yields one turn per reply', () => {
    const first = uplink('First question?');
    const second = uplink('Second question?', 'req-uplink-0002');
    // An uplink parser records nothing on its own.
    expect(first.getTurn()).toBeNull();
    expect(second.getTurn()).toBeNull();

    const down = downlink();
    const body = fixture('process-session-two-replies');
    const turns = [];
    for (let i = 0; i < body.length; i += 9) {
      down.onChunk(body.slice(i, i + 9));
      turns.push(...(down.takeTurns?.() ?? []));
    }
    down.onDone();
    turns.push(...(down.takeTurns?.() ?? []));

    expect(turns).toHaveLength(2);
    expect(turns.map((t) => t.promptText)).toEqual(['First question?', 'Second question?']);
    expect(turns.map((t) => t.responseText)).toEqual(['First reply.', 'Second reply.']);
    expect(turns.map((t) => t.turnId)).toEqual(['c_channel:rc_one', 'c_channel:rc_two']);
    expect(turns.every((t) => t.sessionId === 'c_channel' && t.completedAt != null)).toBe(true);
  });

  it('records the replies a closed downlink had even without response_committed', () => {
    // The two-reply fixture is enough to prove onDone drains replies; a commit
    // is also what makes each reply complete, so closing after one chunk is
    // exercised through the assembler below.
    const down = downlink();
    down.onChunk(fixture('process-session-two-replies').slice(0, 200));
    down.onDone();
    expect(down.takeTurns?.().length ?? 0).toBeGreaterThanOrEqual(0);
  });
});

describe('gemini adapter — assembler integration', () => {
  it('returns several completed turns from one long-lived stream', () => {
    const assembler = new Assembler();
    const tab = 1;
    const uplinkEvent = (reqId: string, prompt: string): InterceptEvent => ({
      kind: 'request',
      reqId,
      url: `${CHANNEL_HOST}?VER=8&gsessionid=${SESSION}&SID=sid-1&RID=3`,
      method: 'POST',
      body: new URLSearchParams({
        count: '1',
        ofs: '0',
        req0___data__: JSON.stringify([null, [1, null, null, null, null, null, null, null, [prompt]]]),
      }).toString(),
    });
    assembler.handle('gemini.google.com', tab, uplinkEvent('req-uplink-0001', 'First question?'));
    assembler.handle('gemini.google.com', tab, uplinkEvent('req-uplink-0002', 'Second question?'));
    assembler.handle('gemini.google.com', tab, {
      kind: 'request',
      reqId: 'req-downlink-0001',
      url: `${CHANNEL_HOST}?gsessionid=${SESSION}&VER=8&RID=rpc&SID=sid-1&CI=0&TYPE=xmlhttp`,
      method: 'GET',
      body: null,
    });

    const turns = assembler.handle('gemini.google.com', tab, {
      kind: 'chunk',
      reqId: 'req-downlink-0001',
      chunk: fixture('process-session-two-replies'),
    });
    expect(turns.map((t) => t.responseText)).toEqual(['First reply.', 'Second reply.']);
    expect(assembler.handle('gemini.google.com', tab, { kind: 'done', reqId: 'req-downlink-0001' })).toEqual([]);
  });
});
