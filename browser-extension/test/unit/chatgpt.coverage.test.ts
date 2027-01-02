import { beforeEach, describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { chatgptAdapter, resetHandoffs } from '../../src/adapters/chatgpt.js';
import { looksLikeChatRequest } from '../../src/adapters/adapter.js';
import { normalizeTurn } from '../../src/shared/normalize.js';
import { attrValue, type AttrPrimitive, type KeyValue } from '../../src/shared/otlp.js';
import type { ChatTurn, Retention } from '../../src/shared/types.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const fixture = (name: string) =>
  readFileSync(path.join(__dirname, '..', '..', 'fixtures', 'chatgpt', `${name}.sse`), 'utf8');

const SEND_URL = 'https://chatgpt.com/backend-api/f/conversation';
const RESUME_URL = 'https://chatgpt.com/backend-api/f/conversation/resume';
const FILES_URL = 'https://chatgpt.com/backend-api/files';

function flat(attrs: KeyValue[]): Record<string, AttrPrimitive | AttrPrimitive[]> {
  const out: Record<string, AttrPrimitive | AttrPrimitive[]> = {};
  for (const a of attrs) {
    const v = attrValue(attrs, a.key);
    if (v !== undefined) out[a.key] = v;
  }
  return out;
}

function attrsByRetention(turn: ChatTurn, retention: Retention) {
  return normalizeTurn(turn, retention).logRecords.map((r) => flat(r.attributes));
}

function runSend(body: Record<string, unknown>, sseName = 'simple-turn', reqId = 'req-cov-1'): ChatTurn {
  const parser = chatgptAdapter.createParser(reqId);
  parser.onRequest(SEND_URL, 'POST', JSON.stringify(body));
  const sse = fixture(sseName);
  for (let i = 0; i < sse.length; i += 19) parser.onChunk(sse.slice(i, i + 19));
  parser.onDone();
  return parser.getTurn()!;
}

beforeEach(() => resetHandoffs());

describe('chatgpt coverage — Projects (g-p-*)', () => {
  it('records a Project gizmo_id as spaceId on every event at every retention level', () => {
    const turn = runSend({
      action: 'next',
      model: 'gpt-5-6-thinking',
      gizmo_id: 'g-p-67a1b2c3d4e5f60718293a4b5c6d7e8f',
      gizmo_type: 'snorlax',
      workspace_id: 'ws-should-never-be-read',
      messages: [
        { id: 'u1', author: { role: 'user' }, content: { content_type: 'text', parts: ['Project question'] } },
      ],
    });

    expect(turn.spaceId).toBe('g-p-67a1b2c3d4e5f60718293a4b5c6d7e8f');
    expect(turn.agentId).toBeUndefined();

    for (const retention of ['full', 'redacted', 'metadata'] as const) {
      const records = attrsByRetention(turn, retention);
      expect(records.length).toBeGreaterThan(0);
      for (const rec of records) {
        expect(rec['beacon.chat.space.id']).toBe('g-p-67a1b2c3d4e5f60718293a4b5c6d7e8f');
        expect(JSON.stringify(rec)).not.toContain('ws-should-never-be-read');
      }
    }
  });

  it('reads Project gizmo_id from conversation_mode when top-level gizmo_id is absent', () => {
    const turn = runSend({
      action: 'next',
      model: 'auto',
      conversation_mode: { kind: 'gizmo_interaction', gizmo_id: 'g-p-9988776655443322' },
      messages: [
        { id: 'u1', author: { role: 'user' }, content: { content_type: 'text', parts: ['Hi'] } },
      ],
    });
    expect(turn.spaceId).toBe('g-p-9988776655443322');
  });

  it('preserves Project spaceId across a stream handoff', () => {
    const send = chatgptAdapter.createParser('req-send');
    send.onRequest(
      SEND_URL,
      'POST',
      JSON.stringify({
        action: 'next',
        model: 'auto',
        gizmo_id: 'g-p-handoff1234',
        messages: [{ id: 'u1', author: { role: 'user' }, content: { content_type: 'text', parts: ['How does Raft work?'] } }],
      }),
    );
    send.onChunk(fixture('handoff-send'));
    send.onDone();

    const resume = chatgptAdapter.createParser('req-resume');
    resume.onRequest(
      RESUME_URL,
      'POST',
      JSON.stringify({ conversation_id: '6b17fd76-0000-4000-8000-00000000c0de', offset: 0 }),
    );
    resume.onChunk(fixture('handoff-resume'));
    resume.onDone();

    const turn = resume.getTurn()!;
    expect(turn.spaceId).toBe('g-p-handoff1234');
  });
});

describe('chatgpt coverage — Custom GPTs (gizmo_id)', () => {
  it('records Custom GPT gizmo_id and optional name as agentId/agentName on every event', () => {
    const turn = runSend({
      action: 'next',
      model: 'gpt-5-6-thinking',
      gizmo_id: 'g-2fkFE8rbu',
      gizmo_type: 'gpt',
      gizmo: { display: { name: 'SQL Helper for alice@example.com' } },
      messages: [
        { id: 'u1', author: { role: 'user' }, content: { content_type: 'text', parts: ['Write a query'] } },
      ],
    });

    expect(turn.agentId).toBe('g-2fkFE8rbu');
    expect(turn.agentName).toBe('SQL Helper for alice@example.com');
    expect(turn.spaceId).toBeUndefined();

    for (const rec of attrsByRetention(turn, 'full')) {
      expect(rec['gen_ai.agent.id']).toBe('g-2fkFE8rbu');
      expect(rec['gen_ai.agent.name']).toBe('SQL Helper for alice@example.com');
    }
    for (const rec of attrsByRetention(turn, 'redacted')) {
      expect(rec['gen_ai.agent.id']).toBe('g-2fkFE8rbu');
      expect(rec['gen_ai.agent.name']).toBe('SQL Helper for [email]');
    }
    for (const rec of attrsByRetention(turn, 'metadata')) {
      expect(rec['gen_ai.agent.id']).toBe('g-2fkFE8rbu');
      expect(rec['gen_ai.agent.name']).toBeUndefined();
    }
  });
});

describe('chatgpt coverage — File and image uploads', () => {
  it('matches POST /backend-api/files in both looksLikeChatRequest and adapter', () => {
    expect(looksLikeChatRequest(FILES_URL)).toBe(true);
    expect(chatgptAdapter.matchesRequest(FILES_URL, 'POST')).toBe(true);
    expect(chatgptAdapter.matchesRequest(`${FILES_URL}/file-123/download`, 'GET')).toBe(false);
    expect(chatgptAdapter.matchesRequest(FILES_URL, 'GET')).toBe(false);
  });

  it('captures attachment metadata from the prompt request body and joins pre-prompt upload metadata', () => {
    const upload = chatgptAdapter.createParser('req-upload-1');
    upload.onRequest(
      FILES_URL,
      'POST',
      JSON.stringify({
        file_name: 'payroll (alice@acme.com).pdf',
        file_size: 48120,
        use_case: 'multimodal',
      }),
    );
    upload.onChunk(
      JSON.stringify({
        status: 'success',
        file_id: 'file-pdf-001',
        upload_url: 'https://files.oaiusercontent.com/signed-secret-token-NEVER-RECORD',
      }),
    );
    upload.onDone();
    expect(upload.getTurn()).toBeNull();

    const turn = runSend({
      action: 'next',
      model: 'gpt-5-6-thinking',
      messages: [
        {
          id: 'u1',
          author: { role: 'user' },
          content: {
            content_type: 'multimodal_text',
            parts: [
              {
                content_type: 'image_asset_pointer',
                asset_pointer: 'file-service://file-img-002',
                size_bytes: 91234,
                width: 800,
                height: 600,
              },
              'Summarize these files',
            ],
          },
          metadata: {
            attachments: [
              {
                id: 'file-pdf-001',
                mimeType: 'application/pdf',
                download_url: 'https://files.oaiusercontent.com/signed-download-NEVER-RECORD',
              },
              {
                id: 'file-img-002',
                name: 'diagram.png',
                mimeType: 'image/png',
                size: 91234,
              },
            ],
          },
        },
      ],
    });

    expect(turn.attachments).toEqual([
      {
        id: 'file-pdf-001',
        name: 'payroll (alice@acme.com).pdf',
        mediaType: 'application/pdf',
        size: 48120,
      },
      {
        id: 'file-img-002',
        name: 'diagram.png',
        mediaType: 'image/png',
        size: 91234,
      },
    ]);

    // Never leaks signed URLs.
    expect(JSON.stringify(turn)).not.toContain('oaiusercontent.com');

    // Full retention: keeps names, types, sizes, ids.
    const fullPrompt = attrsByRetention(turn, 'full').find((r) => r['beacon.event.action'] === 'prompt.submitted')!;
    expect(JSON.parse(String(fullPrompt['beacon.prompt.attachments']))).toEqual([
      { id: 'file-pdf-001', name: 'payroll (alice@acme.com).pdf', media_type: 'application/pdf', size: 48120 },
      { id: 'file-img-002', name: 'diagram.png', media_type: 'image/png', size: 91234 },
    ]);

    // Redacted retention: scrubs emails/tokens in file names.
    const redactedPrompt = attrsByRetention(turn, 'redacted').find((r) => r['beacon.event.action'] === 'prompt.submitted')!;
    expect(JSON.parse(String(redactedPrompt['beacon.prompt.attachments']))).toEqual([
      { id: 'file-pdf-001', name: 'payroll ([email]).pdf', media_type: 'application/pdf', size: 48120 },
      { id: 'file-img-002', name: 'diagram.png', media_type: 'image/png', size: 91234 },
    ]);

    // Metadata retention: no prompt record, with or without attachments, so prompt counts
    // there do not follow uploads; nothing of the attachments leaves on any other record.
    const metaRecords = attrsByRetention(turn, 'metadata');
    expect(metaRecords.find((r) => r['beacon.event.action'] === 'prompt.submitted')).toBeUndefined();
    expect(JSON.stringify(metaRecords)).not.toContain('file-pdf-001');
    const textOnly = runSend(
      {
        action: 'next',
        model: 'gpt-5-6-thinking',
        messages: [{ id: 'u-text', author: { role: 'user' }, content: { content_type: 'text', parts: ['hi'] } }],
      },
      'simple-turn',
      'req-text-only',
    );
    const actions = (t: ChatTurn) => attrsByRetention(t, 'metadata').map((r) => r['beacon.event.action']);
    expect(actions(turn)).toEqual(actions(textOnly));
  });

  it('bounds the pending uploads map so old entries are evicted past the cap', () => {
    for (let i = 0; i < 70; i++) {
      const p = chatgptAdapter.createParser(`req-up-${i}`);
      p.onRequest(FILES_URL, 'POST', JSON.stringify({ file_name: `f${i}.txt`, file_size: i + 1 }));
      p.onChunk(JSON.stringify({ file_id: `file-${i}` }));
      p.onDone();
    }
    const turn = runSend({
      action: 'next',
      model: 'auto',
      messages: [
        {
          id: 'u1',
          author: { role: 'user' },
          content: { content_type: 'text', parts: ['check'] },
          metadata: { attachments: [{ id: 'file-0' }, { id: 'file-69' }] },
        },
      ],
    });
    // file-0 was evicted past the 64-entry cap; file-69 is still joined.
    expect(turn.attachments).toEqual([
      { id: 'file-0' },
      { id: 'file-69', name: 'f69.txt', size: 70 },
    ]);
  });

  it('records an image-only prompt with empty text', () => {
    const turn = runSend({
      action: 'next',
      model: 'auto',
      messages: [
        {
          id: 'u1',
          author: { role: 'user' },
          content: {
            content_type: 'multimodal_text',
            parts: [
              {
                content_type: 'image_asset_pointer',
                asset_pointer: 'sediment://file_0000img',
                size_bytes: 2048,
              },
            ],
          },
        },
      ],
    });
    expect(turn.attachments).toEqual([
      { id: 'file_0000img', mediaType: 'image/*', size: 2048 },
    ]);
  });
});

describe('chatgpt coverage — non-search tools and Canvas', () => {
  it('never records passages of uploaded files that the file tool quotes back (tether_quote)', () => {
    const frames = [
      { id: 'u-file-1', author: { role: 'user' }, content: { content_type: 'text', parts: ['What does the report say?'] }, recipient: 'all' },
      { id: 'call-file-1', author: { role: 'assistant' }, content: { content_type: 'code', language: 'unknown', text: '{"queries":["revenue"]}' }, recipient: 'file_search.msearch' },
      { id: 'reply-file-1', author: { role: 'tool', name: 'file_search' }, content: { content_type: 'tether_quote', url: 'file-abc', domain: 'report.pdf', title: 'report.pdf', text: 'CONFIDENTIAL-EXCERPT revenue was 9M' }, recipient: 'all' },
      { id: 'asst-file-1', author: { role: 'assistant' }, content: { content_type: 'text', parts: ['It says revenue grew.'] }, metadata: { model_slug: 'gpt-5-6-thinking' }, recipient: 'all', channel: 'final' },
    ];
    const sse =
      'event: delta_encoding\ndata: "v1"\n\n' +
      frames.map((m, c) => `event: delta\ndata: ${JSON.stringify({ p: '', o: 'add', v: { message: m }, c })}\n\n`).join('') +
      'data: {"type":"message_stream_complete","conversation_id":"6c000000-0000-4000-8000-000000000002"}\n\ndata: [DONE]\n\n';
    const parser = chatgptAdapter.createParser('req-file-tool');
    parser.onRequest(SEND_URL, 'POST', JSON.stringify({ action: 'next', messages: [frames[0]] }));
    parser.onChunk(sse);
    parser.onDone();
    const turn = parser.getTurn()!;

    expect(turn.responseText).toBe('It says revenue grew.');
    expect(turn.toolCalls.map((t) => t.name)).toEqual(['file_search.msearch']);
    expect(turn.toolCalls[0].arguments).toEqual({ queries: ['revenue'] });
    expect(turn.toolCalls[0].result ?? '').toBe('');
    for (const retention of ['full', 'redacted'] as const) {
      expect(JSON.stringify(normalizeTurn(turn, retention))).not.toContain('CONFIDENTIAL-EXCERPT');
    }
  });

  it('captures python code interpreter arguments/output and canvas document writes as tool calls', () => {
    const turn = runSend(
      {
        action: 'next',
        model: 'gpt-5-6-thinking',
        messages: [
          { id: 'u-tool-1', author: { role: 'user' }, content: { content_type: 'text', parts: ['Run a calculation and draft a note in canvas'] } },
        ],
      },
      'python-and-canvas',
    );

    expect(turn.responseText).toBe('I calculated 42 and created the Summary canvas document.');
    expect(turn.toolCalls).toEqual([
      {
        id: 'call-py-1',
        name: 'python',
        arguments: 'print(6 * 7)',
        result: '42\n',
      },
      {
        id: 'call-canvas-1',
        name: 'canmore.create_textdoc',
        arguments: { name: 'Summary', type: 'document', content: 'Result is 42.' },
        result: 'Created document Summary',
      },
    ]);
  });
});
