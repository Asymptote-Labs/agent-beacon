import { describe, it, expect, afterEach } from 'vitest';
import { chatgptAdapter } from '../../src/adapters/chatgpt.js';

const reqBody = JSON.stringify({
  action: 'next',
  messages: [{ id: 'u1', author: { role: 'user' }, content: { content_type: 'text', parts: ['hi'] } }],
});

function sse(events: object[]): string {
  const seed = {
    p: '',
    o: 'add',
    v: {
      message: {
        id: 'asst-0001',
        author: { role: 'assistant' },
        content: { content_type: 'text', parts: [''] },
        status: 'in_progress',
        metadata: {},
      },
    },
  };
  const frames = ['event: delta\ndata: ' + JSON.stringify(seed)];
  for (const e of events) frames.push('event: delta\ndata: ' + JSON.stringify(e));
  frames.push('data: [DONE]');
  return frames.join('\n\n') + '\n\n';
}

function run(events: object[]) {
  const parser = chatgptAdapter.createParser('req-proto');
  parser.onRequest('https://chatgpt.com/backend-api/f/conversation', 'POST', reqBody);
  parser.onChunk(sse(events));
  parser.onDone();
  return parser.getTurn();
}

afterEach(() => {
  delete (Object.prototype as Record<string, unknown>).polluted;
  delete (Object.prototype as Record<string, unknown>).pollutedBatch;
});

describe('chatgpt adapter - delta paths through prototype keys', () => {
  it('still records ordinary appends', () => {
    const turn = run([{ p: '/message/content/parts/0', o: 'append', v: 'Hello' }]);
    expect(turn?.responseText).toBe('Hello');
  });

  it('does not write through __proto__, constructor or prototype', () => {
    const turn = run([
      { p: '/message/content/parts/0', o: 'append', v: 'Hello' },
      { p: '/__proto__/polluted', o: 'add', v: 'yes' },
      { p: '/message/__proto__/polluted', o: 'replace', v: 'yes' },
      { p: '/constructor/prototype/polluted', o: 'add', v: 'yes' },
      { p: '/message/prototype/polluted', o: 'append', v: 'yes' },
      {
        o: 'patch',
        p: '',
        v: [{ p: '/__proto__/pollutedBatch', o: 'add', v: 'yes' }],
      },
      { p: '/__proto__/polluted', o: 'remove' },
    ]);
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
    expect(({} as Record<string, unknown>).pollutedBatch).toBeUndefined();
    expect(turn?.responseText).toBe('Hello');
  });
});
