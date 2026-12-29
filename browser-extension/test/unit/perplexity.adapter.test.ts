import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { applyPatch, perplexityAdapter } from '../../src/adapters/perplexity.js';
import type { ChatTurn } from '../../src/shared/types.js';
import { turnToEnvelope } from '../../src/shared/normalize.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const FIXTURES = path.join(__dirname, '..', '..', 'fixtures', 'perplexity');
const stream = (name: string) => readFileSync(path.join(FIXTURES, `${name}.sse`), 'utf8');
const request = (name: string) => readFileSync(path.join(FIXTURES, `${name}.request.json`), 'utf8');
const ASK_URL = 'https://www.perplexity.ai/rest/sse/perplexity_ask';

function run(body: string, requestBody: string | null, chunkSize = 7): ChatTurn | null {
  const parser = perplexityAdapter.createParser('req-0001');
  parser.onRequest(ASK_URL, 'POST', requestBody);
  for (let i = 0; i < body.length; i += chunkSize) parser.onChunk(body.slice(i, i + chunkSize));
  parser.onDone();
  return parser.getTurn();
}

const recorded = (name: string, chunkSize?: number) => run(stream(name), request(name), chunkSize)!;

/** Builds an SSE stream from message frames, as Perplexity frames them. */
function frames(...messages: object[]): string {
  return messages.map((m) => `event: message\ndata: ${JSON.stringify(m)}\n\n`).join('');
}
const END = 'event: end_of_stream\ndata: {}\n\n';
const THREAD = { context_uuid: 'thread-1', backend_uuid: 'answer-1', display_model: 'claude48opusthinking' };

describe('perplexity adapter: which requests it reads', () => {
  it('reads the ask stream on www.perplexity.ai only', () => {
    expect(perplexityAdapter.matchesHost('www.perplexity.ai')).toBe(true);
    expect(perplexityAdapter.matchesHost('perplexity.ai')).toBe(false); // redirects to www, runs no page
    expect(perplexityAdapter.matchesHost('labs.perplexity.ai')).toBe(false);
  });

  it('takes the ask POST, with or without a query string, and nothing else', () => {
    expect(perplexityAdapter.matchesRequest(ASK_URL, 'POST')).toBe(true);
    expect(perplexityAdapter.matchesRequest(`${ASK_URL}?version=2.18`, 'POST')).toBe(true);
    expect(perplexityAdapter.matchesRequest(`${ASK_URL}/reconnect/abc`, 'POST')).toBe(false);
    expect(perplexityAdapter.matchesRequest(ASK_URL, 'GET')).toBe(false);
    expect(perplexityAdapter.matchesRequest('https://www.perplexity.ai/rest/sse/related-queries/abc', 'GET')).toBe(false);
    expect(perplexityAdapter.matchesRequest('https://www.perplexity.ai/rest/thread/abc', 'POST')).toBe(false);
  });
});

// auto.sse: an Auto answer recorded from a free account on 2026-12-09 (fixtures/perplexity/README.md).
describe('perplexity adapter: a recorded Auto answer', () => {
  const turn = recorded('auto');

  it('takes the query, and both the model asked for and the model that answered', () => {
    expect(turn.site).toBe('perplexity_web');
    expect(turn.promptText).toBe('What causes ocean tides?');
    expect(turn.inputMessages).toEqual([{ role: 'user', text: 'What causes ocean tides?' }]);
    expect(turn.requestModel).toBe('turbo');
    expect(turn.responseModel).toBe('turbo');
  });

  it('names the session by the thread and the turn by the answer', () => {
    expect(turn.sessionId).toBe('00000000-0000-4000-8000-000000000002');
    expect(turn.turnId).toBe('00000000-0000-4000-8000-000000000002:00000000-0000-4000-8000-000000000001');
  });

  it('reads the whole answer once, from the workflow text item', () => {
    expect(turn.responseText).toHaveLength(1804);
    expect(turn.responseText.startsWith("Ocean tides are caused mainly by the Moon's gravity, with a ")).toBe(true);
    expect(turn.outputMessages).toEqual([{ role: 'assistant', text: turn.responseText }]);
  });

  it('is complete', () => {
    expect(turn.completedAt).toBeTypeOf('number');
  });

  it('records the search as one web_search call with its queries and source names and URLs', () => {
    expect(turn.toolCalls).toHaveLength(1);
    const [search] = turn.toolCalls;
    expect(search.name).toBe('web_search');
    expect(search.arguments).toEqual({ queries: ['What causes ocean tides?'] });
    const results = (search.result as { results: { name: string; url: string }[] }).results;
    expect(results).toHaveLength(10);
    for (const result of results) expect(Object.keys(result).sort()).toEqual(['name', 'url']);
    expect(new Set(results.map((r) => r.url)).size).toBe(10);
  });

  it('reports no token usage', () => {
    expect(turn.usage).toBeUndefined();
  });

  it('gives the same turn however the stream is split', () => {
    for (const size of [1, 64, 4096, 1 << 20]) {
      expect(recorded('auto', size)).toEqual({ ...turn, startedAt: expect.any(Number), completedAt: expect.any(Number) });
    }
  });

  it('is reported as served by Perplexity, with the model that answered', () => {
    const envelope = JSON.stringify(turnToEnvelope(turn, 'full'));
    expect(envelope).toContain('"key":"gen_ai.provider.name","value":{"stringValue":"perplexity"}');
    expect(envelope).toContain('"key":"gen_ai.response.model","value":{"stringValue":"turbo"}');
  });
});

// followup-1.sse and followup-2.sse: a question and a follow-up typed in the same thread.
describe('perplexity adapter: a follow-up in the same thread', () => {
  const first = recorded('followup-1');
  const followup = recorded('followup-2');

  it('was recorded as a follow-up of the first answer', () => {
    const params = JSON.parse(request('followup-2')).params;
    expect(params.query_source).toBe('followup');
    expect(first.turnId.endsWith(`:${params.last_backend_uuid}`)).toBe(true);
  });

  it('keeps the session and gets a turn of its own', () => {
    expect(followup.sessionId).toBe(first.sessionId);
    expect(followup.turnId).not.toBe(first.turnId);
  });

  it('reads the follow-up answer and its own search', () => {
    expect(followup.promptText).toBe('How strong are tides during a full moon?');
    expect(followup.responseText).toHaveLength(1182);
    expect(followup.responseText.startsWith('Tides around a full moon are stronger than average, but only')).toBe(true);
    expect(followup.toolCalls[0].arguments).toEqual({ queries: ['spring tides full moon how much higher tidal range percent'] });
  });
});

describe('perplexity adapter: what never leaves the parser', () => {
  it('copies no token, id, location, history or attachment from the request or the stream', () => {
    const body = JSON.parse(request('followup-2'));
    Object.assign(body.params, {
      visitor_id: 'SECRET-VISITOR',
      user_nextauth_id: 'SECRET-USER',
      client_coordinates: { latitude: 12.3456, longitude: 65.4321 },
      browser_history_summary: ['SECRET-HISTORY'],
      attachments: ['https://ppl-ai-file-upload.s3.amazonaws.com/SECRET-ATTACHMENT'],
      timezone: 'SECRET/ZONE',
    });
    const turn = run(stream('followup-2'), JSON.stringify(body))!;
    const emitted = JSON.stringify(turn) + JSON.stringify(turnToEnvelope(turn, 'full'));
    for (const secret of ['FIXTURE-READ-WRITE-TOKEN', 'SECRET-VISITOR', 'SECRET-USER', '12.3456', 'SECRET-HISTORY', 'SECRET-ATTACHMENT', 'SECRET/ZONE']) {
      expect(emitted).not.toContain(secret);
    }
    expect(turn.raw).toEqual({
      request: { mode: 'copilot', search_focus: 'internet', sources: ['web'], query_source: 'followup' },
    });
  });
});

describe('perplexity adapter: partial and odd streams', () => {
  it('records a stopped answer as a partial turn with the text streamed so far', () => {
    const body = stream('auto');
    const cut = body.slice(0, body.indexOf('"final_sse_message":true'));
    const turn = run(cut.slice(0, cut.lastIndexOf('\n\nevent:') + 2), request('auto'))!;
    expect(turn.completedAt).toBeUndefined();
    expect(turn.responseText.length).toBeGreaterThan(0);
    expect("Ocean tides are caused mainly by the Moon's gravity".startsWith(turn.responseText.slice(0, 20))).toBe(true);
  });

  it('completes on end_of_stream even without final_sse_message', () => {
    const workflow = { steps: [{ items: [{ type: 'WORKFLOW_ITEM_TEXT', payload: { text_payload: { chunks: ['Hi'] } } }] }] };
    const turn = run(frames({ ...THREAD, blocks: [{ intended_usage: 'workflow_root', workflow_block: workflow }] }) + END, null)!;
    expect(turn.responseText).toBe('Hi');
    expect(turn.completedAt).toBeTypeOf('number');
  });

  it('keeps what arrived before an error event, unfinished', () => {
    const workflow = { steps: [{ items: [{ type: 'WORKFLOW_ITEM_TEXT', payload: { text_payload: { chunks: ['Partial'] } } }] }] };
    const body =
      frames({ ...THREAD, blocks: [{ intended_usage: 'workflow_root', workflow_block: workflow }] }) +
      'event: error\ndata: {"error_code":"GENERIC_FAILED_RESPONSE"}\n\n';
    const turn = run(body, null)!;
    expect(turn.responseText).toBe('Partial');
    expect(turn.completedAt).toBeUndefined();
    expect(turn.responseModel).toBe('claude48opusthinking');
  });

  it('skips frames that are not JSON and blocks it does not know', () => {
    const body =
      'event: message\ndata: {not json\n\n' +
      frames({ ...THREAD, blocks: [{ intended_usage: 'something_new', mystery_block: { x: 1 } }, { intended_usage: 'workflow_root', diff_block: { field: 'workflow_block', patches: [{ op: 'add', path: '/steps/9/items/0', value: 1 }] } }] }) +
      END;
    expect(run(body, JSON.stringify({ query_str: 'q', params: {} }))!).toMatchObject({ promptText: 'q', responseText: '', toolCalls: [] });
  });

  it('gives a stream cut before the thread id a synthetic session, never the answer id', () => {
    const turn = run('', JSON.stringify({ query_str: 'q', params: { frontend_uuid: 'front-1' } }))!;
    expect(turn.sessionId).toBe('perplexity-unknown-req-0001');
    expect(turn.turnId).toBe('perplexity-unknown-req-0001:front-1');
  });

  it('records nothing for a request that carried no query and got no answer', () => {
    expect(run('', null)).toBeNull();
  });
});

// Earlier builds sent the answer as an ask_text block; the captures of 2026-12-09 no longer do.
describe('perplexity adapter: the older ask_text answer block', () => {
  it('appends ask_text chunk patches and reads a mirrored answer once', () => {
    const body =
      frames(
        { ...THREAD, blocks: [{ intended_usage: 'ask_text', markdown_block: { chunks: ['Hello'], progress: 'IN_PROGRESS' } }, { intended_usage: 'ask_text_0_markdown', markdown_block: { chunks: ['Hello'] } }] },
        { ...THREAD, blocks: [{ intended_usage: 'ask_text', diff_block: { field: 'markdown_block', patches: [{ op: 'add', path: '/chunks/1', value: ' world' }] } }, { intended_usage: 'ask_text_0_markdown', diff_block: { field: 'markdown_block', patches: [{ op: 'add', path: '/chunks/1', value: ' world' }] } }] },
      ) + END;
    expect(run(body, null)!.responseText).toBe('Hello world');
  });

  it('prefers the full answer of a DONE snapshot', () => {
    const body = frames(
      { ...THREAD, blocks: [{ intended_usage: 'ask_text', markdown_block: { chunks: ['Hel'] } }] },
      { ...THREAD, final_sse_message: true, blocks: [{ intended_usage: 'ask_text', markdown_block: { chunks: ['Hel', 'lo'], answer: 'Hello.', progress: 'DONE' } }] },
    );
    expect(run(body, null)!.responseText).toBe('Hello.');
  });
});

describe('applyPatch', () => {
  it('adds, replaces and removes by RFC 6902 paths, appending with "-"', () => {
    const doc = { a: [1, 2], 'b/c': { '~d': 1 } };
    applyPatch(doc, { op: 'add', path: '/a/-', value: 3 });
    applyPatch(doc, { op: 'add', path: '/a/0', value: 0 });
    applyPatch(doc, { op: 'replace', path: '/b~1c/~0d', value: 2 });
    applyPatch(doc, { op: 'remove', path: '/a/1' });
    expect(doc).toEqual({ a: [0, 2, 3], 'b/c': { '~d': 2 } });
  });

  it('replaces the whole document for the empty path', () => {
    expect(applyPatch({ a: 1 }, { op: 'replace', path: '', value: { b: 2 } })).toEqual({ b: 2 });
  });

  it('leaves the document alone when the path does not resolve', () => {
    const doc = { a: [1] };
    applyPatch(doc, { op: 'add', path: '/missing/0', value: 1 });
    applyPatch(doc, { op: 'add', path: '/a/5', value: 1 });
    applyPatch(doc, { op: 'replace', path: '/a/1', value: 1 });
    expect(doc).toEqual({ a: [1] });
  });

  it('never writes through a prototype key', () => {
    const doc = { a: {} };
    const paths = [
      '/__proto__/polluted',
      '/constructor/prototype/polluted',
      '/a/__proto__/polluted',
      '/toString/polluted',
      '/polluted/__proto__',
    ];
    for (const path of paths) {
      applyPatch(doc, { op: 'add', path, value: true });
    }
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
    expect(Object.getPrototypeOf(doc.a)).toBe(Object.prototype);
    expect(doc).toEqual({ a: {} });
  });
});

// space.request.json: the request body of a question asked inside a Space, with the ids replaced.
describe('perplexity adapter: a question asked inside a Space', () => {
  const inSpace = run(stream('auto'), request('space'))!;
  const outside = recorded('auto');
  const attrs = (turn: ChatTurn, retention: 'full' | 'redacted' | 'metadata') =>
    turnToEnvelope(turn, retention).resourceLogs[0].scopeLogs[0].logRecords.map((record) =>
      Object.fromEntries(
        record.attributes.map((a) => [a.key, 'stringValue' in a.value ? a.value.stringValue : undefined]),
      ),
    );

  it('takes the Space id from target_collection_uuid', () => {
    expect(inSpace.spaceId).toBe('00000000-0000-4000-8000-0000000000c1');
  });

  it('leaves the Space unset outside a Space', () => {
    expect(outside.spaceId).toBeUndefined();
  });

  it('ignores a Space id that is not a non-empty string', () => {
    const parser = perplexityAdapter.createParser('req-0002');
    parser.onRequest(ASK_URL, 'POST', JSON.stringify({ query_str: 'q', params: { target_collection_uuid: 42 } }));
    expect(parser.getTurn()?.spaceId).toBeUndefined();
  });

  it('sends the id on every record at every retention, never the raw request', () => {
    for (const retention of ['full', 'redacted', 'metadata'] as const) {
      const records = attrs(inSpace, retention);
      expect(records.length).toBeGreaterThan(0);
      for (const record of records) {
        expect(record['beacon.chat.space.id']).toBe('00000000-0000-4000-8000-0000000000c1');
      }
    }
    for (const record of attrs(outside, 'full')) expect(record['beacon.chat.space.id']).toBeUndefined();
  });
});
