// ChatGPT stream handoff: a turn that moves from POST /backend-api/f/conversation to
// POST /backend-api/f/conversation/resume is recorded once, by the resume stream, under
// the conversation id, and an inline turn is unchanged.
//
// The handoff-*.sse fixtures are synthetic: the endpoint and the resume request body
// ({conversation_id, offset}) are from a real handed-off turn, but its stream bodies were
// not captured, so the frames follow the recorded simple-turn.sse format. Replace them
// with a recording (npm run record:fixtures -- --site chatgpt --handoff) when one exists.
import { beforeEach, describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { chatgptAdapter, resetHandoffs } from '../../src/adapters/chatgpt.js';
import type { TurnParser } from '../../src/adapters/adapter.js';
import { Assembler } from '../../src/background/assembler.js';
import type { InterceptEvent } from '../../src/shared/types.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const fixture = (name: string) =>
  readFileSync(path.join(__dirname, '..', '..', 'fixtures', 'chatgpt', `${name}.sse`), 'utf8');

const CONV = '6b17fd76-0000-4000-8000-00000000c0de';
const SEND_URL = 'https://chatgpt.com/backend-api/f/conversation';
const RESUME_URL = 'https://chatgpt.com/backend-api/f/conversation/resume';
const PROMPT = 'How does Raft work?';
const ANSWER = 'Raft elects a leader with randomized timeouts, then replicates its log to followers.';

const sendBody = JSON.stringify({
  action: 'next',
  model: 'auto',
  messages: [{ id: 'u1', author: { role: 'user' }, content: { content_type: 'text', parts: [PROMPT] } }],
});
const resumeBody = (offset: number) => JSON.stringify({ conversation_id: CONV, offset });

function stream(reqId: string, url: string, body: string, sse: string, chunkSize = 9): TurnParser {
  const p = chatgptAdapter.createParser(reqId);
  p.onRequest(url, 'POST', body);
  for (let i = 0; i < sse.length; i += chunkSize) p.onChunk(sse.slice(i, i + chunkSize));
  p.onDone();
  return p;
}

beforeEach(() => resetHandoffs());

describe('chatgpt handoff — request matching', () => {
  it('matches the resume POST alongside the send POST', () => {
    expect(chatgptAdapter.matchesRequest(SEND_URL, 'POST')).toBe(true);
    expect(chatgptAdapter.matchesRequest(RESUME_URL, 'POST')).toBe(true);
    expect(chatgptAdapter.matchesRequest('https://chatgpt.com/backend-api/conversation/resume', 'POST')).toBe(true);
  });

  it('still ignores other conversation sub-resources and non-POST resumes', () => {
    expect(chatgptAdapter.matchesRequest(RESUME_URL, 'GET')).toBe(false);
    expect(chatgptAdapter.matchesRequest(`${SEND_URL}/init`, 'POST')).toBe(false);
    expect(chatgptAdapter.matchesRequest(`https://chatgpt.com/backend-api/conversation/${CONV}`, 'POST')).toBe(false);
    expect(chatgptAdapter.matchesRequest(`${RESUME_URL}/extra`, 'POST')).toBe(false);
  });
});

describe('chatgpt handoff — one turn per handed-off turn', () => {
  it('the send stream that hands off asks to be held, and records nothing once a resume takes it over', () => {
    const send = stream('req-send', SEND_URL, sendBody, fixture('handoff-send'));
    expect(send.holdMs!()).toBeGreaterThan(0);
    stream('req-resume', RESUME_URL, resumeBody(0), fixture('handoff-resume'));
    expect(send.holdMs!()).toBe(0);
    expect(send.getTurn()).toBeNull();
  });

  it('a handed-off send stream no resume claims is recorded as it stands, prompt included', () => {
    const turn = stream('req-send', SEND_URL, sendBody, fixture('handoff-send')).getTurn()!;
    expect(turn.promptText).toBe(PROMPT);
    expect(turn.responseText).toBe('Raft elects a leader');
    expect(turn.completedAt).toBeUndefined();
    expect(turn.sessionId).toBe(CONV);
    // Recorded as it stands: a resume after that records the answer alone, not the prompt again.
    expect(stream('req-late', RESUME_URL, resumeBody(0), fixture('handoff-resume')).getTurn()!.promptText).toBe('');
  });

  it('a send stream that ends with [DONE] after its handoff is still held, and the turn recorded once', () => {
    const send = stream('req-send', SEND_URL, sendBody, fixture('handoff-send') + 'data: [DONE]\n\n');
    expect(send.holdMs!()).toBeGreaterThan(0);
    const turn = stream('req-resume', RESUME_URL, resumeBody(0), fixture('handoff-resume')).getTurn()!;
    expect(turn.promptText).toBe(PROMPT);
    expect(turn.responseText).toBe(ANSWER);
    expect(send.getTurn()).toBeNull();
  });

  it('an inline turn is not held', () => {
    expect(stream('req-inline', SEND_URL, sendBody, fixture('simple-turn')).holdMs!()).toBe(0);
  });

  it('the resume stream records the turn with the prompt, the full answer and the conversation id', () => {
    stream('req-send', SEND_URL, sendBody, fixture('handoff-send'));
    const turn = stream('req-resume', RESUME_URL, resumeBody(0), fixture('handoff-resume')).getTurn()!;
    expect(turn.sessionId).toBe(CONV);
    expect(turn.promptText).toBe(PROMPT);
    expect(turn.responseText).toBe(ANSWER);
    expect(turn.turnId).toBe(`${CONV}:asst-handoff-1`);
    expect(turn.responseModel).toBe('gpt-5-6-thinking');
    expect(turn.completedAt).toBeDefined();
  });

  it('a resume from a later offset continues the text the send stream already had', () => {
    stream('req-send', SEND_URL, sendBody, fixture('handoff-send'));
    const turn = stream('req-resume', RESUME_URL, resumeBody(5), fixture('handoff-resume-mid')).getTurn()!;
    expect(turn.responseText).toBe(ANSWER);
    expect(turn.promptText).toBe(PROMPT);
    expect(turn.sessionId).toBe(CONV);
  });

  it('is the same for every chunk size', () => {
    for (const size of [1, 3, 64, 4096]) {
      resetHandoffs();
      stream('req-send', SEND_URL, sendBody, fixture('handoff-send'), size);
      const turn = stream('req-resume', RESUME_URL, resumeBody(0), fixture('handoff-resume'), size).getTurn()!;
      expect(turn.responseText).toBe(ANSWER);
    }
  });

  it('a resume with no send stream to join (another tab, a reload) is still recorded once', () => {
    const turn = stream('req-resume', RESUME_URL, resumeBody(0), fixture('handoff-resume')).getTurn()!;
    expect(turn.sessionId).toBe(CONV);
    expect(turn.responseText).toBe(ANSWER);
    expect(turn.promptText).toBe('');
  });

  it('a parked handoff is claimed once, and a second resume of the same turn records nothing', () => {
    stream('req-send', SEND_URL, sendBody, fixture('handoff-send'));
    expect(stream('req-resume', RESUME_URL, resumeBody(0), fixture('handoff-resume')).getTurn()!.promptText).toBe(PROMPT);
    expect(stream('req-resume-2', RESUME_URL, resumeBody(0), fixture('handoff-resume')).getTurn()).toBeNull();
  });

  it('an inline turn is unchanged', () => {
    const turn = stream('req-inline', SEND_URL, sendBody, fixture('simple-turn')).getTurn()!;
    expect(turn.responseText).toBe('Good evening! Hello to you as well. Hope your day is going well.');
    expect(turn.promptText).toBe(PROMPT);
  });
});

// The same chat open in a second tab while the reply is written: the first tab streams the
// turn inline, the second resumes it. Seen live: without this, both recorded the answer.
describe('chatgpt handoff — the same turn resumed in a second tab', () => {
  // The inline send stream of the same turn as handoff-resume (same conversation and message).
  const inline = fixture('handoff-resume');
  const inlineBody = JSON.stringify({ ...JSON.parse(sendBody), conversation_id: CONV });

  it('records nothing for the resume when the inline stream already recorded the turn', () => {
    const first = stream('req-send', SEND_URL, inlineBody, inline).getTurn()!;
    expect(first.promptText).toBe(PROMPT);
    expect(first.responseText).toBe(ANSWER);
    expect(stream('req-tab2', RESUME_URL, resumeBody(0), fixture('handoff-resume')).getTurn()).toBeNull();
  });

  it('records nothing for the resume when it ends while the inline stream is still open', () => {
    const send = chatgptAdapter.createParser('req-send');
    send.onRequest(SEND_URL, 'POST', inlineBody);
    send.onChunk(inline.slice(0, 400));
    expect(stream('req-tab2', RESUME_URL, resumeBody(0), fixture('handoff-resume')).getTurn()).toBeNull();
    send.onChunk(inline.slice(400));
    send.onDone();
    const turn = send.getTurn()!;
    expect(turn.promptText).toBe(PROMPT);
    expect(turn.responseText).toBe(ANSWER);
  });

  it('does not let an earlier turn of the conversation suppress a resume of a new one', () => {
    stream('req-old', SEND_URL, inlineBody, fixture('handoff-resume'));
    const newer = fixture('handoff-resume').replace(/asst-handoff-1/g, 'asst-handoff-2');
    expect(stream('req-tab2', RESUME_URL, resumeBody(0), newer).getTurn()!.turnId).toBe(`${CONV}:asst-handoff-2`);
  });
});

describe('chatgpt handoff — through the assembler', () => {
  const ev = {
    request: (reqId: string, url: string, body: string): InterceptEvent => ({ kind: 'request', reqId, url, method: 'POST', body }),
    chunk: (reqId: string, chunk: string): InterceptEvent => ({ kind: 'chunk', reqId, chunk }),
    done: (reqId: string): InterceptEvent => ({ kind: 'done', reqId }),
  };

  it('delivers exactly one turn for the send + resume pair', () => {
    let now = 1_000;
    const a = new Assembler({}, () => now);
    const out = [
      ...a.handle('chatgpt.com', 7, ev.request('s', SEND_URL, sendBody)),
      ...a.handle('chatgpt.com', 7, ev.chunk('s', fixture('handoff-send'))),
      ...a.handle('chatgpt.com', 7, ev.done('s')),
      ...a.handle('chatgpt.com', 7, ev.request('r', RESUME_URL, resumeBody(0))),
      ...a.handle('chatgpt.com', 7, ev.chunk('r', fixture('handoff-resume'))),
      ...a.handle('chatgpt.com', 7, ev.done('r')),
    ];
    expect(out).toHaveLength(1);
    expect(out[0].sessionId).toBe(CONV);
    expect(out[0].promptText).toBe(PROMPT);
    expect(out[0].responseText).toBe(ANSWER);
    // The send stream is held until its time is up, then records nothing: the resume took it.
    expect(a.active).toBe(1);
    now += 60_000;
    expect(a.sweep()).toHaveLength(0);
    expect(a.active).toBe(0);
  });

  it('delivers the prompt of a handed-off turn no resume claims, when the hold runs out', () => {
    let now = 1_000;
    const a = new Assembler({}, () => now);
    a.handle('chatgpt.com', 7, ev.request('s', SEND_URL, sendBody));
    a.handle('chatgpt.com', 7, ev.chunk('s', fixture('handoff-send')));
    expect(a.handle('chatgpt.com', 7, ev.done('s'))).toHaveLength(0);
    now += 60_000;
    const out = a.sweep();
    expect(out).toHaveLength(1);
    expect(out[0].promptText).toBe(PROMPT);
    expect(out[0].completedAt).toBeUndefined();
  });

  it('releases a held stream at its due time, and one another took over at once', () => {
    let now = 1_000;
    const a = new Assembler({}, () => now);
    a.handle('chatgpt.com', 7, ev.request('s', SEND_URL, sendBody));
    a.handle('chatgpt.com', 7, ev.chunk('s', fixture('handoff-send') + 'data: [DONE]\n\n'));
    a.handle('chatgpt.com', 7, ev.done('s'));
    const due = a.nextHeldDue()!;
    expect(due - now).toBeGreaterThan(0);
    expect(due - now).toBeLessThan(30_000); // well under the worker's idle limit
    expect(a.releaseDue()).toHaveLength(0);
    // The resume takes it over: the held stream is let go without waiting.
    const out = [
      ...a.handle('chatgpt.com', 7, ev.request('r', RESUME_URL, resumeBody(0))),
      ...a.handle('chatgpt.com', 7, ev.chunk('r', fixture('handoff-resume'))),
      ...a.handle('chatgpt.com', 7, ev.done('r')),
    ];
    expect(out).toHaveLength(1);
    expect(a.releaseDue()).toHaveLength(0);
    expect(a.active).toBe(0);
    expect(a.nextHeldDue()).toBeUndefined();
  });

  it('delivers a held turn at once when its tab closes', () => {
    const a = new Assembler();
    a.handle('chatgpt.com', 7, ev.request('s', SEND_URL, sendBody));
    a.handle('chatgpt.com', 7, ev.chunk('s', fixture('handoff-send')));
    a.handle('chatgpt.com', 7, ev.done('s'));
    expect(a.closeTab(7).map((t) => t.promptText)).toEqual([PROMPT]);
    expect(a.active).toBe(0);
  });

  it('delivers one turn when a second tab resumes a reply the first tab streams inline', () => {
    const a = new Assembler();
    const inlineBody = JSON.stringify({ ...JSON.parse(sendBody), conversation_id: CONV });
    const body = fixture('handoff-resume');
    const out = [
      ...a.handle('chatgpt.com', 1, ev.request('s', SEND_URL, inlineBody)),
      ...a.handle('chatgpt.com', 1, ev.chunk('s', body.slice(0, 500))),
      ...a.handle('chatgpt.com', 2, ev.request('r', RESUME_URL, resumeBody(0))),
      ...a.handle('chatgpt.com', 2, ev.chunk('r', body)),
      ...a.handle('chatgpt.com', 1, ev.chunk('s', body.slice(500))),
      ...a.handle('chatgpt.com', 1, ev.done('s')),
      ...a.handle('chatgpt.com', 2, ev.done('r')),
    ];
    expect(out).toHaveLength(1);
    expect(out[0].promptText).toBe(PROMPT);
    expect(out[0].responseText).toBe(ANSWER);
  });
});
