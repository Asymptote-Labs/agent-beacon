// ChatGPT background tab: when a tab returns from the background, ChatGPT fetches the
// conversation as JSON (GET /backend-api/conversations/{id}) and cancels the send stream it
// was reading. The finished answer is in that JSON, not the stream. Seen live: the JSON
// arrived 1.2 s before the page cancelled the stream, and before this, the turn was recorded
// with an empty, unfinished answer.
//
// background-conversation.json and background-send.sse are synthetic: their shapes (the
// `messages` list, `current_node`, the message fields) follow a recorded conversation, the
// text does not. create_time is set per test.
import { beforeEach, describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { chatgptAdapter, resetHandoffs } from '../../src/adapters/chatgpt.js';
import type { TurnParser } from '../../src/adapters/adapter.js';
import { Assembler } from '../../src/background/assembler.js';
import type { InterceptEvent } from '../../src/shared/types.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const dir = path.join(__dirname, '..', '..', 'fixtures', 'chatgpt');
const SEND_SSE = readFileSync(path.join(dir, 'background-send.sse'), 'utf8');

const CONV = '6b18110b-0000-4000-8000-00000000b6a0';
const SEND_URL = 'https://chatgpt.com/backend-api/f/conversation';
const CONV_URL = `https://chatgpt.com/backend-api/conversations/${CONV}`;
const PROMPT = 'How many solutions does the eight queens puzzle have?';
const ANSWER = 'There are 92 solutions on an 8×8 board, 12 of them distinct up to rotation and reflection.';

const sendBody = JSON.stringify({
  action: 'next',
  model: 'auto',
  messages: [{ id: 'u1', author: { role: 'user' }, content: { content_type: 'text', parts: [PROMPT] } }],
});

/** The conversation JSON, its messages stamped `secondsAgo` before now. */
function conversation(edit: (c: any) => void = () => {}, secondsAgo = 0): string {
  const c = JSON.parse(readFileSync(path.join(dir, 'background-conversation.json'), 'utf8'));
  const t = Date.now() / 1000 - secondsAgo;
  for (const m of c.messages) m.create_time = m.update_time = t;
  edit(c);
  return JSON.stringify(c);
}

function openSend(): TurnParser {
  const p = chatgptAdapter.createParser('req-send');
  p.onRequest(SEND_URL, 'POST', sendBody);
  p.onChunk(SEND_SSE);
  return p;
}

function snapshot(body: string, reqId = 'req-conv'): TurnParser {
  const p = chatgptAdapter.createParser(reqId);
  p.onRequest(CONV_URL, 'GET', null);
  for (let i = 0; i < body.length; i += 97) p.onChunk(body.slice(i, i + 97));
  p.onDone();
  return p;
}

beforeEach(() => resetHandoffs());

describe('chatgpt background tab — request matching', () => {
  it('matches a GET of one conversation, as JSON', () => {
    expect(chatgptAdapter.matchesRequest(CONV_URL, 'GET')).toBe(true);
    expect(chatgptAdapter.matchesRequest(`https://chatgpt.com/backend-api/conversation/${CONV}`, 'GET')).toBe(true);
  });

  it('ignores the conversation list, sub-resources and other methods', () => {
    expect(chatgptAdapter.matchesRequest('https://chatgpt.com/backend-api/conversations', 'GET')).toBe(false);
    expect(chatgptAdapter.matchesRequest(`${CONV_URL}/ads`, 'GET')).toBe(false);
    expect(chatgptAdapter.matchesRequest(`https://chatgpt.com/backend-api/bazaar/conversation/${CONV}/ads`, 'GET')).toBe(false);
    expect(chatgptAdapter.matchesRequest(CONV_URL, 'DELETE')).toBe(false);
    expect(chatgptAdapter.matchesRequest(SEND_URL, 'GET')).toBe(false);
  });
});

describe('chatgpt background tab — the conversation JSON finishes a cut-off turn', () => {
  it('JSON first, then the cancel (as seen live): one complete turn, with the prompt', () => {
    const send = openSend();
    expect(snapshot(conversation()).getTurn()).toBeNull();
    send.onDone(); // the page cancels the stream
    const turn = send.getTurn()!;
    expect(turn.promptText).toBe(PROMPT);
    expect(turn.responseText).toBe(ANSWER);
    expect(turn.completedAt).toBeDefined();
    expect(turn.sessionId).toBe(CONV);
    expect(turn.turnId).toBe(`${CONV}:asst-bg-1`);
    expect(turn.responseModel).toBe('gpt-6-t-mini');
  });

  it('cancel first, then the JSON: the held send stream is taken over, one complete turn with the prompt', () => {
    const send = openSend();
    send.onDone();
    expect(send.holdMs!()).toBeGreaterThan(0);
    const done = snapshot(conversation()).getTurn()!;
    expect(done.promptText).toBe(PROMPT);
    expect(done.responseText).toBe(ANSWER);
    expect(done.completedAt).toBeDefined();
    expect(done.turnId).toBe(`${CONV}:asst-bg-1`);
    expect(send.getTurn()).toBeNull();
  });

  it('cancel first before any answer streamed (reasoning only): still one turn, prompt and answer together', () => {
    const send = chatgptAdapter.createParser('req-think');
    send.onRequest(SEND_URL, 'POST', sendBody);
    send.onChunk(SEND_SSE.slice(0, SEND_SSE.indexOf('event: delta\n'))); // the conversation id, no answer message yet
    send.onDone();
    const done = snapshot(conversation()).getTurn()!;
    expect(done.promptText).toBe(PROMPT);
    expect(done.responseText).toBe(ANSWER);
    expect(send.getTurn()).toBeNull();
  });

  it('a cut-off stream the JSON never finishes is recorded as it stands, once its hold runs out', () => {
    const send = openSend();
    send.onDone();
    const partial = send.getTurn()!;
    expect(partial.promptText).toBe(PROMPT);
    expect(partial.completedAt).toBeUndefined();
    // Too late: it was recorded with the prompt already.
    expect(snapshot(conversation()).getTurn()).toBeNull();
  });

  it('a resume of a stream the page cancelled mid-reply claims it: one turn, prompt included', () => {
    const send = openSend();
    send.onDone(); // cancelled, no handoff event
    const resume = chatgptAdapter.createParser('req-resume');
    resume.onRequest('https://chatgpt.com/backend-api/f/conversation/resume', 'POST', JSON.stringify({ conversation_id: CONV, offset: 0 }));
    resume.onChunk(SEND_SSE.replace('"There are 92 solutions"', JSON.stringify(ANSWER)) + 'data: [DONE]\n\n');
    resume.onDone();
    const turn = resume.getTurn()!;
    expect(turn.promptText).toBe(PROMPT);
    expect(turn.responseText).toBe(ANSWER);
    expect(turn.completedAt).toBeDefined();
    expect(send.holdMs!()).toBe(0);
    expect(send.getTurn()).toBeNull();
  });

  it('a handed-off send stream with no resume is finished by the conversation JSON', () => {
    const send = chatgptAdapter.createParser('req-ho');
    send.onRequest(SEND_URL, 'POST', sendBody);
    send.onChunk(SEND_SSE + `data: {"type": "stream_handoff", "conversation_id": "${CONV}"}\n\n`);
    send.onDone();
    const done = snapshot(conversation()).getTurn()!;
    expect(done.promptText).toBe(PROMPT);
    expect(done.responseText).toBe(ANSWER);
    expect(send.getTurn()).toBeNull();
  });

  it('an answer split by a web search keeps every segment', () => {
    const send = openSend();
    snapshot(
      conversation((c) => {
        const [user, sys, think, recap, last] = c.messages;
        const seg = { ...last, id: 'seg-1', status: 'finished_successfully', end_turn: false, content: { content_type: 'text', parts: ['There are 92 solutions on an 8×8 board, '] } };
        const call = { ...last, id: 'call-1', recipient: 'web.run', end_turn: false, content: { content_type: 'code', text: '{}' } };
        const tool = { ...last, id: 'tool-1', author: { role: 'tool', name: 'web.run', metadata: {} }, end_turn: null, content: { content_type: 'text', parts: ['results'] } };
        last.content = { content_type: 'text', parts: ['12 of them distinct up to rotation and reflection.'] };
        c.messages = [user, sys, think, recap, seg, call, tool, last];
      }),
    );
    send.onDone();
    expect(send.getTurn()!.responseText).toBe(ANSWER);
  });

  it('never takes the previous turn’s answer, even one finished seconds before this send', () => {
    const send = openSend(); // its stream echoed user-bg-1
    snapshot(
      conversation((c) => {
        // The JSON still ends at the previous turn: another user message, its answer just finished.
        const prevUser = { ...c.messages[0], id: 'user-prev' };
        const prevAnswer = { ...c.messages[4], id: 'asst-prev', content: { content_type: 'text', parts: ['An earlier answer.'] } };
        c.messages = [prevUser, prevAnswer];
        c.current_node = 'asst-prev';
      }),
    );
    send.onDone();
    expect(send.getTurn()!.completedAt).toBeUndefined();
    expect(send.getTurn()!.responseText).not.toContain('earlier');
  });

  it('only the newest turn counts: an earlier turn’s segments are not joined in', () => {
    const send = openSend();
    snapshot(
      conversation((c) => {
        const old = { ...c.messages[4], id: 'asst-old', content: { content_type: 'text', parts: ['Earlier answer. '] } };
        const oldUser = { ...c.messages[0], id: 'user-old' };
        c.messages = [oldUser, old, ...c.messages];
      }),
    );
    send.onDone();
    expect(send.getTurn()!.responseText).toBe(ANSWER);
  });

  it('a snapshot that finished a cut-off turn does not hold the conversation afterwards', () => {
    const send = openSend();
    send.onDone();
    snapshot(conversation()).getTurn();
    // A later turn of the same conversation, resumed from another device, is still recorded.
    const later = chatgptAdapter.createParser('req-resume');
    later.onRequest('https://chatgpt.com/backend-api/f/conversation/resume', 'POST', JSON.stringify({ conversation_id: CONV, offset: 0 }));
    later.onChunk(SEND_SSE.replace(/asst-bg-1/g, 'asst-bg-2') + 'data: [DONE]\n\n');
    later.onDone();
    expect(later.getTurn()!.turnId).toBe(`${CONV}:asst-bg-2`);
  });

  it('records nothing when a chat is just opened (no turn in flight)', () => {
    expect(snapshot(conversation()).getTurn()).toBeNull();
  });

  it('does not finish the turn with an answer that is still being written', () => {
    const send = openSend();
    snapshot(conversation((c) => (c.messages[4].status = 'in_progress')));
    send.onDone();
    expect(send.getTurn()!.completedAt).toBeUndefined();
  });

  it('does not finish the turn when the newest message is not an answer', () => {
    const send = openSend();
    snapshot(conversation((c) => (c.current_node = 'recap-bg-1')));
    send.onDone();
    expect(send.getTurn()!.completedAt).toBeUndefined();
  });

  it('before the stream echoes the user message, creation time decides: an older answer is not taken', () => {
    const send = chatgptAdapter.createParser('req-noecho');
    send.onRequest(SEND_URL, 'POST', sendBody);
    send.onChunk(SEND_SSE.replace(/event: delta\ndata: \{[^\n]*"user-bg-1"[^\n]*\n\n/, ''));
    snapshot(conversation(() => {}, 60 * 60));
    send.onDone();
    const turn = send.getTurn()!;
    expect(turn.completedAt).toBeUndefined();
    expect(turn.responseText).not.toBe(ANSWER);
  });

  it('reads the older `mapping` shape too, following parents back to the user message', () => {
    const send = openSend();
    snapshot(
      conversation((c) => {
        const ids = c.messages.map((m: any) => m.id);
        c.mapping = Object.fromEntries(c.messages.map((m: any, i: number) => [m.id, { id: m.id, message: m, parent: ids[i - 1] ?? null }]));
        delete c.messages;
      }),
    );
    send.onDone();
    expect(send.getTurn()!.responseText).toBe(ANSWER);
  });

  it('a stream that finishes on its own is unchanged by a later fetch of the chat', () => {
    const inline = SEND_SSE + 'data: {"type": "message_stream_complete"}\n\ndata: [DONE]\n\n';
    const send = chatgptAdapter.createParser('req-inline');
    send.onRequest(SEND_URL, 'POST', sendBody);
    send.onChunk(inline);
    send.onDone();
    expect(send.getTurn()!.responseText).toBe('There are 92 solutions');
    expect(snapshot(conversation()).getTurn()).toBeNull();
  });
});

describe('chatgpt background tab — through the assembler', () => {
  const ev = {
    request: (reqId: string, url: string, method: string, body: string | null): InterceptEvent => ({ kind: 'request', reqId, url, method, body }),
    chunk: (reqId: string, chunk: string): InterceptEvent => ({ kind: 'chunk', reqId, chunk }),
    done: (reqId: string): InterceptEvent => ({ kind: 'done', reqId }),
    error: (reqId: string): InterceptEvent => ({ kind: 'error', reqId, message: 'AbortError: The user aborted a request.' }),
  };

  it('delivers one complete turn for the live sequence: stream, conversation JSON, cancel', () => {
    const a = new Assembler();
    const json = conversation();
    const out = [
      ...a.handle('chatgpt.com', 3, ev.request('s', SEND_URL, 'POST', sendBody)),
      ...a.handle('chatgpt.com', 3, ev.chunk('s', SEND_SSE)),
      ...a.handle('chatgpt.com', 3, ev.request('g', CONV_URL, 'GET', null)),
      ...a.handle('chatgpt.com', 3, ev.chunk('g', json)),
      ...a.handle('chatgpt.com', 3, ev.done('g')),
      ...a.handle('chatgpt.com', 3, ev.error('s')),
    ];
    expect(out).toHaveLength(1);
    expect(out[0].promptText).toBe(PROMPT);
    expect(out[0].responseText).toBe(ANSWER);
    expect(out[0].completedAt).toBeDefined();
    expect(a.active).toBe(0);
  });
});
