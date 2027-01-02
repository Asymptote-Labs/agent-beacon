import { describe, it, expect } from 'vitest';
import { normalizeTurn, turnToEnvelope } from '../../src/shared/normalize.js';
import {
  attrValue,
  type AttrPrimitive,
  type KeyValue,
  type LogRecord,
} from '../../src/shared/otlp.js';
import type { BrowserIdentity } from '../../src/shared/browser-identity.js';
import type { ChatTurn, Retention } from '../../src/shared/types.js';

function baseTurn(over: Partial<ChatTurn> = {}): ChatTurn {
  return {
    site: 'claude_web',
    sessionId: 'conv-123',
    turnId: 'conv-123:1',
    requestModel: 'claude-opus-4-8',
    responseModel: 'claude-opus-4-8',
    promptText: 'What is 2+2?',
    inputMessages: [{ role: 'user', text: 'What is 2+2?' }],
    outputMessages: [{ role: 'assistant', text: '4' }],
    responseText: '4',
    toolCalls: [],
    usage: { inputTokens: 10, outputTokens: 2 },
    startedAt: 1_700_000_000_000,
    completedAt: 1_700_000_002_000,
    captureMode: 'sse',
    ...over,
  };
}

function flat(attrs: KeyValue[]): Record<string, AttrPrimitive | AttrPrimitive[]> {
  const out: Record<string, AttrPrimitive | AttrPrimitive[]> = {};
  for (const a of attrs) {
    const v = attrValue(attrs, a.key);
    if (v !== undefined) out[a.key] = v;
  }
  return out;
}

/** Find the record for a given beacon.event.action. */
function byAction(recs: LogRecord[], action: string): LogRecord | undefined {
  return recs.find((r) => flat(r.attributes)['beacon.event.action'] === action);
}

function normalize(turn: ChatTurn, retention: Retention = 'full') {
  return normalizeTurn(turn, retention);
}

describe('normalizeTurn — full retention, simple completed turn', () => {
  const { resourceAttributes, logRecords } = normalize(baseTurn());
  const res = flat(resourceAttributes);
  const promptRec = byAction(logRecords, 'prompt.submitted')!;
  const respRec = byAction(logRecords, 'agent.response.completed')!;

  it('emits a prompt.submitted AND an agent.response.completed record', () => {
    expect(logRecords).toHaveLength(2);
    expect(promptRec).toBeTruthy();
    expect(respRec).toBeTruthy();
  });

  it('sets resource attrs identifying the browser source', () => {
    expect(res['beacon.harness.name']).toBe('claude_web');
    expect(res['beacon.origin']).toBe('browser-extension');
    expect(res['gen_ai.provider.name']).toBe('anthropic');
    expect(res['service.name']).toBe('agent-beacon-browser-collector');
  });

  it('puts prompt text on the prompt.submitted record (category prompt)', () => {
    const p = flat(promptRec.attributes);
    expect(p['beacon.event.category']).toBe('prompt');
    expect(p['beacon.prompt.text']).toBe('What is 2+2?');
  });

  it('keeps the response record focused on the response (no prompt.text)', () => {
    const r = flat(respRec.attributes);
    expect(r['beacon.event.category']).toBe('agent');
    expect(r['beacon.prompt.text']).toBeUndefined();
    expect(String(r['gen_ai.output.messages'])).toContain('4');
  });

  it('uses the conversation id for both session and gen_ai.conversation', () => {
    const r = flat(respRec.attributes);
    expect(r['beacon.session.id']).toBe('conv-123');
    expect(r['gen_ai.conversation.id']).toBe('conv-123');
  });

  it('emits the semconv input count, which includes cache reads and writes', () => {
    // Anthropic's usage.input_tokens excludes both cache counts, but the OTel
    // GenAI semconv input_tokens "SHOULD include all types of input tokens,
    // including cached tokens". The collector reduces every semconv input by
    // the cache counts beside it, so emitting Anthropic's disjoint count here
    // would have it subtract the cache a second time.
    const records = normalize(
      baseTurn({
        usage: { inputTokens: 37, outputTokens: 214, cacheCreationInputTokens: 1024, cacheReadInputTokens: 18500 },
      }),
    ).logRecords;
    const r = flat(byAction(records, 'agent.response.completed')!.attributes);
    expect(r['gen_ai.usage.input_tokens']).toBe(37 + 1024 + 18500);
    expect(r['gen_ai.usage.output_tokens']).toBe(214);
  });

  it('adds only the cache counts the stream reported to the input count', () => {
    const records = normalize(
      baseTurn({ usage: { inputTokens: 37, outputTokens: 5, cacheReadInputTokens: 900 } }),
    ).logRecords;
    const r = flat(byAction(records, 'agent.response.completed')!.attributes);
    expect(r['gen_ai.usage.input_tokens']).toBe(937);
    expect(r['gen_ai.usage.cache_creation.input_tokens']).toBeUndefined();
  });

  it('does not invent an input count from cache counts alone', () => {
    const records = normalize(
      baseTurn({ usage: { outputTokens: 5, cacheReadInputTokens: 900 } }),
    ).logRecords;
    const r = flat(byAction(records, 'agent.response.completed')!.attributes);
    expect(r['gen_ai.usage.input_tokens']).toBeUndefined();
    expect(r['gen_ai.usage.cache_read.input_tokens']).toBe(900);
  });

  it('emits the one-hour cache-write subset, clamped to the write count', () => {
    const emit = (cacheCreationInputTokens: number, cacheCreation1hInputTokens?: number) =>
      flat(
        byAction(
          normalize(
            baseTurn({
              usage: { inputTokens: 37, outputTokens: 214, cacheCreationInputTokens, cacheCreation1hInputTokens },
            }),
          ).logRecords,
          'agent.response.completed',
        )!.attributes,
      );
    const r = emit(20000, 16000);
    expect(r['gen_ai.usage.cache_creation.input_tokens']).toBe(20000);
    expect(r['gen_ai.usage.cache_creation.ephemeral_1h_input_tokens']).toBe(16000);
    // A breakdown larger than its count is a malformed record, not extra writes.
    expect(emit(500, 900)['gen_ai.usage.cache_creation.ephemeral_1h_input_tokens']).toBe(500);
    // Unreported stays absent, never a guessed zero.
    expect(emit(500)['gen_ai.usage.cache_creation.ephemeral_1h_input_tokens']).toBeUndefined();
  });

  it('omits cache attributes entirely when the stream reported none', () => {
    const r = flat(respRec.attributes);
    expect(r['gen_ai.usage.cache_creation.input_tokens']).toBeUndefined();
    expect(r['gen_ai.usage.cache_creation.ephemeral_1h_input_tokens']).toBeUndefined();
    expect(r['gen_ai.usage.cache_read.input_tokens']).toBeUndefined();
  });

  it('does NOT set fields the exporter fills', () => {
    for (const rec of logRecords) {
      const a = flat(rec.attributes);
      for (const forbidden of ['vendor', 'product', 'schema_version', 'timestamp']) {
        expect(a[forbidden]).toBeUndefined();
        expect(res[forbidden]).toBeUndefined();
      }
    }
  });

  it('timestamps prompt from startedAt and response from completedAt', () => {
    expect(promptRec.timeUnixNano).toBe('1700000000000000000');
    expect(respRec.timeUnixNano).toBe('1700000002000000000');
  });
});

describe('normalizeTurn — a turn with no prompt', () => {
  // A regenerated answer: claude.ai's retry_completion sends an empty prompt.
  it('emits no prompt.submitted record, only the response', () => {
    const { logRecords } = normalize(baseTurn({ promptText: '', inputMessages: [] }));
    expect(byAction(logRecords, 'prompt.submitted')).toBeUndefined();
    expect(byAction(logRecords, 'agent.response.completed')).toBeTruthy();
  });
});

describe('normalizeTurn — retention modes', () => {
  it('metadata retention drops the prompt.submitted record and all text', () => {
    const { logRecords } = normalize(baseTurn(), 'metadata');
    expect(byAction(logRecords, 'prompt.submitted')).toBeUndefined();
    const r = flat(byAction(logRecords, 'agent.response.completed')!.attributes);
    expect(r['beacon.prompt.text']).toBeUndefined();
    expect(r['gen_ai.output.messages']).toBeUndefined();
    expect(r['beacon.content.retention']).toBe('metadata');
    // Metadata still present:
    expect(r['gen_ai.request.model']).toBe('claude-opus-4-8');
    expect(r['gen_ai.usage.output_tokens']).toBe(2);
    expect(r['beacon.response.chars']).toBe(1);
  });

  it('redacted retention scrubs emails from the prompt.submitted text', () => {
    const turn = baseTurn({ promptText: 'email me at alice@example.com please' });
    const p = flat(byAction(normalize(turn, 'redacted').logRecords, 'prompt.submitted')!.attributes);
    expect(p['beacon.prompt.text']).toBe('email me at [email] please');
    expect(p['beacon.content.retention']).toBe('redacted');
  });

  // A long run of word characters with no '@', such as a base64 blob, made the email pattern
  // rescan from every position: about 2s for 64 KB, growing with the square of the length.
  it('redacted retention scrubs a long token-like run in linear time', () => {
    const turn = baseTurn({ promptText: 'x'.repeat(1 << 20) });
    const started = performance.now();
    normalize(turn, 'redacted');
    expect(performance.now() - started).toBeLessThan(1000);
  });
});

describe('normalizeTurn — tool calls', () => {
  const turn = baseTurn({
    toolCalls: [
      { id: 'toolu_1', name: 'web_search', arguments: { q: 'weather' }, result: 'sunny' },
    ],
  });
  const { logRecords } = normalize(turn);

  it('emits prompt.submitted + agent.response.completed + tool.invoked', () => {
    expect(logRecords).toHaveLength(3);
    const tool = flat(byAction(logRecords, 'tool.invoked')!.attributes);
    expect(tool['beacon.event.category']).toBe('tool');
    expect(tool['tool.name']).toBe('web_search');
    expect(tool['gen_ai.tool.call.name']).toBe('web_search');
    expect(tool['gen_ai.tool.call.id']).toBe('toolu_1');
    expect(tool['gen_ai.tool.call.arguments']).toBe('{"q":"weather"}');
    expect(tool['gen_ai.tool.call.result']).toBe('sunny');
  });
});

describe('normalizeTurn — partial/aborted stream', () => {
  it('marks an incomplete response as agent.response (not completed)', () => {
    const turn = baseTurn({ completedAt: undefined });
    const { logRecords } = normalize(turn);
    expect(byAction(logRecords, 'agent.response')).toBeTruthy();
    expect(byAction(logRecords, 'agent.response.completed')).toBeUndefined();
    // Prompt still captured.
    expect(byAction(logRecords, 'prompt.submitted')).toBeTruthy();
  });
});

describe('normalizeTurn — browser identity', () => {
  const edge: BrowserIdentity = {
    name: 'Microsoft Edge',
    version: '153',
    brands: ['Microsoft Edge 153', 'Not_A Brand 8', 'Chromium 153'],
    original: 'Mozilla/5.0 (X11; Linux x86_64) Chrome/153.0.0.0 Safari/537.36 Edg/153.0.0.0',
  };

  it('emits OTel semconv user_agent.* and browser.brands as resource attributes', () => {
    const { resourceAttributes } = normalizeTurn(baseTurn(), 'full', edge);
    const res = flat(resourceAttributes);
    expect(res['user_agent.name']).toBe('Microsoft Edge');
    expect(res['user_agent.version']).toBe('153');
    expect(res['user_agent.original']).toBe(edge.original);
    expect(res['browser.brands']).toEqual(['Microsoft Edge 153', 'Not_A Brand 8', 'Chromium 153']);
  });

  it('encodes browser.brands as an OTLP arrayValue of strings', () => {
    const { resourceAttributes } = normalizeTurn(baseTurn(), 'full', edge);
    const kv = resourceAttributes.find((a) => a.key === 'browser.brands');
    expect(kv?.value).toEqual({
      arrayValue: {
        values: [
          { stringValue: 'Microsoft Edge 153' },
          { stringValue: 'Not_A Brand 8' },
          { stringValue: 'Chromium 153' },
        ],
      },
    });
  });

  it('puts identity on the resource, so every record of the turn (incl. tools) carries it', () => {
    const turn = baseTurn({ toolCalls: [{ id: 't1', name: 'web_search', arguments: { q: 'x' } }] });
    const env = turnToEnvelope(turn, 'full', edge);
    expect(env.resourceLogs).toHaveLength(1);
    expect(flat(env.resourceLogs[0].resource.attributes)['user_agent.name']).toBe('Microsoft Edge');
    expect(env.resourceLogs[0].scopeLogs[0].logRecords).toHaveLength(3);
  });

  it('survives metadata retention (identity is metadata, not content)', () => {
    const res = flat(normalizeTurn(baseTurn(), 'metadata', edge).resourceAttributes);
    expect(res['user_agent.name']).toBe('Microsoft Edge');
    expect(res['browser.brands']).toBeDefined();
  });

  it('omits optional fields it does not have (no version, no UA string, no brands)', () => {
    const res = flat(normalizeTurn(baseTurn(), 'full', { name: 'Chromium', brands: [] }).resourceAttributes);
    expect(res['user_agent.name']).toBe('Chromium');
    expect('user_agent.version' in res).toBe(false);
    expect('user_agent.original' in res).toBe(false);
    expect('browser.brands' in res).toBe(false);
  });

  it('emits no browser attributes at all when identity is unknown (no regression)', () => {
    const without = normalizeTurn(baseTurn(), 'full').resourceAttributes;
    expect(without.map((a) => a.key)).toEqual([
      'beacon.origin',
      'beacon.harness.name',
      'service.name',
      'gen_ai.provider.name',
    ]);
  });
});

describe('normalizeTurn — prompt id', () => {
  it('puts the turn id on every record as beacon.prompt.id', () => {
    const { logRecords } = normalize(
      baseTurn({ toolCalls: [{ id: 'tool-1', name: 'web_search', arguments: { q: 'x' } }] }),
    );
    expect(logRecords.length).toBeGreaterThanOrEqual(3);
    for (const rec of logRecords) {
      expect(flat(rec.attributes)['beacon.prompt.id']).toBe('conv-123:1');
    }
  });

  it('omits it when the adapter had no turn id, rather than sharing one fallback id', () => {
    const { logRecords } = normalize(baseTurn({ turnId: '' }));
    for (const rec of logRecords) {
      expect(flat(rec.attributes)['beacon.prompt.id']).toBeUndefined();
    }
  });
});

describe('normalizeTurn — attachments and retention', () => {
  const withAttachments = baseTurn({
    attachments: [
      {
        id: 'file-1',
        name: 'invoice-alice@example.com.pdf',
        mediaType: 'application/pdf',
        sizeBytes: 4096,
      },
      {
        id: 'drive-1',
        name: 'Roadmap.docx',
        source: 'gdrive',
      },
    ],
  });

  it('keeps full attachment metadata on prompt.submitted under full retention', () => {
    const promptRec = byAction(normalize(withAttachments, 'full').logRecords, 'prompt.submitted')!;
    const p = flat(promptRec.attributes);
    expect(JSON.parse(String(p['beacon.prompt.attachments']))).toEqual([
      {
        id: 'file-1',
        name: 'invoice-alice@example.com.pdf',
        media_type: 'application/pdf',
        size_bytes: 4096,
      },
      {
        id: 'drive-1',
        name: 'Roadmap.docx',
        source: 'gdrive',
      },
    ]);
  });

  it('scrubs sensitive tokens/emails from attachment names under redacted retention', () => {
    const promptRec = byAction(normalize(withAttachments, 'redacted').logRecords, 'prompt.submitted')!;
    const p = flat(promptRec.attributes);
    expect(JSON.parse(String(p['beacon.prompt.attachments']))).toEqual([
      {
        id: 'file-1',
        name: '[email]',
        media_type: 'application/pdf',
        size_bytes: 4096,
      },
      {
        id: 'drive-1',
        name: 'Roadmap.docx',
        source: 'gdrive',
      },
    ]);
  });

  it('drops attachment names and prompt text under metadata retention while keeping type, size, id, and source', () => {
    const promptRec = byAction(normalize(withAttachments, 'metadata').logRecords, 'prompt.submitted')!;
    const p = flat(promptRec.attributes);
    expect(p['beacon.prompt.text']).toBeUndefined();
    expect(p['gen_ai.input.messages']).toBeUndefined();
    expect(JSON.parse(String(p['beacon.prompt.attachments']))).toEqual([
      {
        id: 'file-1',
        media_type: 'application/pdf',
        size_bytes: 4096,
      },
      {
        id: 'drive-1',
        source: 'gdrive',
      },
    ]);
  });

  it('emits prompt.submitted for an attachment-only prompt with no prompt text', () => {
    const attOnly = baseTurn({
      promptText: '',
      inputMessages: [],
      attachments: [{ id: 'img-1', name: 'shot.png', mediaType: 'image/png', sizeBytes: 1024 }],
    });
    const promptRec = byAction(normalize(attOnly, 'full').logRecords, 'prompt.submitted')!;
    expect(promptRec).toBeTruthy();
    const p = flat(promptRec.attributes);
    expect(p['beacon.prompt.text']).toBeUndefined();
    expect(JSON.parse(String(p['beacon.prompt.attachments']))).toEqual([
      { id: 'img-1', name: 'shot.png', media_type: 'image/png', size_bytes: 1024 },
    ]);
  });
});
