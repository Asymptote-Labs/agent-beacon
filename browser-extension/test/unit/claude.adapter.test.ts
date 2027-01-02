import { beforeEach, describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  claudeAdapter,
  resetClaudeState,
  useClaudeStateStore,
  type ClaudeStateSnapshot,
} from '../../src/adapters/claude.js';
import { looksLikeChatRequest, type TurnParser } from '../../src/adapters/adapter.js';
import { turnToEnvelope } from '../../src/shared/normalize.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const fixture = (name: string) =>
  readFileSync(path.join(__dirname, '..', '..', 'fixtures', 'claude', `${name}.sse`), 'utf8');

const CONV = '11111111-2222-3333-4444-555555555555';
const URL = `/api/organizations/org-x/chat_conversations/${CONV}/completion`;

/** Feed a body through a fresh parser in tiny, boundary-crossing chunks. */
function run(name: string, prompt: string, chunkSize = 7): TurnParser {
  const parser = claudeAdapter.createParser('req-0001');
  parser.onRequest(URL, 'POST', JSON.stringify({ prompt, conversation_id: CONV }));
  const body = fixture(name);
  for (let i = 0; i < body.length; i += chunkSize) parser.onChunk(body.slice(i, i + chunkSize));
  parser.onDone();
  return parser;
}

describe('claude adapter — simple turn', () => {
  const turn = run('simple-turn', 'What is the capital of France?')!.getTurn()!;

  it('captures the prompt from the request body', () => {
    expect(turn.promptText).toBe('What is the capital of France?');
  });
  it('captures the conversation id from the URL', () => {
    expect(turn.sessionId).toBe(CONV);
  });
  it('captures the model', () => {
    expect(turn.responseModel).toBe('claude-opus-4-8');
  });
  it('leaves every usage count undefined when the stream carries no usage object', () => {
    // This fixture is recorded claude.ai traffic, and it carries no `usage` at
    // all. Unknown must stay unknown rather than becoming zero: a zero would sum
    // into token rollups as a real observation of "this turn cost nothing".
    expect(turn.usage?.inputTokens).toBeUndefined();
    expect(turn.usage?.outputTokens).toBeUndefined();
    expect(turn.usage?.cacheCreationInputTokens).toBeUndefined();
    expect(turn.usage?.cacheReadInputTokens).toBeUndefined();
  });
  it('marks the turn completed', () => {
    expect(turn.completedAt).toBeTypeOf('number');
    expect(turn.toolCalls).toHaveLength(0);
  });
});

it('keeps valid Claude events in a chunk that also contains a null payload', () => {
  const parser = claudeAdapter.createParser('req-0001');
  parser.onRequest(URL, 'POST', JSON.stringify({ prompt: 'What is the capital of France?' }));
  parser.onChunk('data: null\n\n' + fixture('simple-turn'));
  parser.onDone();

  const turn = parser.getTurn()!;
  expect(turn.responseText).toBe('Paris.');
  expect(turn.completedAt).toBeTypeOf('number');
});

describe('claude adapter — tool call', () => {
  const turn = run('with-tool-call', 'What is the weather today?')!.getTurn()!;

  it('captures the tool call with assembled JSON arguments', () => {
    expect(turn.toolCalls).toHaveLength(1);
    expect(turn.toolCalls[0].name).toBe('web_search');
    expect(turn.toolCalls[0].id).toBe('toolu_abc');
    expect(turn.toolCalls[0].arguments).toEqual({ query: 'weather today' });
  });
  it('still captures the accompanying text', () => {
    expect(turn.responseText).toBe('Let me check the weather.');
  });
});

describe('claude adapter — chunk-size invariance', () => {
  it('produces the same response text regardless of chunk boundaries', () => {
    const texts = [1, 3, 13, 100, 5000].map(
      (n) => run('simple-turn', 'x', n).getTurn()!.responseText,
    );
    for (const t of texts) expect(t).toBe('Paris.');
  });
});

// The usage fixture is synthetic, not recorded traffic: no claude.ai capture on
// hand carries a `usage` object (see the simple-turn assertions above). It pins
// the Anthropic streaming shape the parser is written against, so that if and
// when claude.ai does start sending counts, the four fields land in the right
// places instead of silently going to input_tokens or nowhere.
describe('claude adapter -- usage counts', () => {
  const turn = run('with-usage', 'What is the capital of France?')!.getTurn()!;

  it('captures uncached input and both cache counts from message_start', () => {
    expect(turn.usage?.inputTokens).toBe(37);
    expect(turn.usage?.cacheCreationInputTokens).toBe(1024);
    expect(turn.usage?.cacheReadInputTokens).toBe(18500);
  });

  it('takes output_tokens from message_delta, not the message_start placeholder', () => {
    // message_start reports output_tokens:1 as a placeholder. Reading it there
    // would report 1 output token for any stream that aborts before
    // message_delta, which is worse than reporting nothing.
    expect(turn.usage?.outputTokens).toBe(214);
  });
});

// The Messages API breaks cache writes down by TTL under usage.cache_creation.
// The one-hour part is billed at 2x input against 1.25x for five-minute writes,
// so it is kept as the subset of cache_creation_input_tokens it is.
describe('claude adapter -- one-hour cache writes', () => {
  const turn = run('with-cache-ttl', 'What is the capital of France?')!.getTurn()!;

  it('captures the one-hour subset beside the write count', () => {
    expect(turn.usage?.cacheCreationInputTokens).toBe(20000);
    expect(turn.usage?.cacheCreation1hInputTokens).toBe(16000);
  });

  it('keeps the subset when message_delta repeats the counts without the breakdown', () => {
    // message_delta repeats the flat counts but not cache_creation; a payload
    // that omits a field must never clear it.
    expect(turn.usage?.outputTokens).toBe(214);
    expect(turn.usage?.cacheCreation1hInputTokens).toBe(16000);
  });

  it('reports no subset for a stream without the breakdown', () => {
    const plain = run('with-usage', 'What is the capital of France?')!.getTurn()!;
    expect(plain.usage?.cacheCreation1hInputTokens).toBeUndefined();
  });
});

describe('claude adapter -- partial stream usage', () => {
  it('reports no output tokens when the stream aborts before message_delta', () => {
    const parser = claudeAdapter.createParser('req-0001');
    parser.onRequest(URL, 'POST', JSON.stringify({ prompt: 'hi', conversation_id: CONV }));
    const body = fixture('with-usage');
    parser.onChunk(body.slice(0, body.indexOf('event: message_delta')));
    parser.onDone();
    const turn = parser.getTurn()!;
    expect(turn.usage?.outputTokens).toBeUndefined();
    // The input side is already final at message_start, so it survives the abort.
    expect(turn.usage?.inputTokens).toBe(37);
    expect(turn.usage?.cacheReadInputTokens).toBe(18500);
  });
});

// web-search.sse is a sanitized October 2026 claude.ai capture: claude.ai runs
// web_search itself and streams each result as a tool_result block, between
// thinking blocks, pings and citation deltas.
describe('claude adapter -- server-side tool results', () => {
  const turn = run('web-search', 'Search the web for the latest NASA news.')!.getTurn()!;

  it('pairs each tool_result with the tool_use it answers', () => {
    expect(turn.toolCalls.map((t) => [t.id, t.name, t.arguments])).toEqual([
      ['toolu_search_1', 'web_search', { mode: 'standard', query: 'NASA news today' }],
      ['toolu_search_2', 'web_search', { mode: 'standard', query: 'NASA October 2026' }],
    ]);
    const [first, second] = turn.toolCalls.map((t) => t.result as { title: string }[]);
    expect(first.map((r) => r.title)).toEqual(['NASA News Today', 'Latest NASA Updates']);
    expect(second.map((r) => r.title)).toEqual(['Artemis Accords Signatories']);
  });

  it('keeps only the answer text, not thinking summaries or citations', () => {
    expect(turn.responseText).toBe('One recent NASA headline: a new country signed the Artemis Accords.');
  });

  it('takes the model and turn key from message_start', () => {
    expect(turn.responseModel).toBe('claude-opus-5-5');
    expect(turn.turnId).toBe(`${CONV}:00000000-0000-7000-8000-000000000002`);
    expect(turn.completedAt).toBeTypeOf('number');
  });

  it('ignores a tool_result that names no captured tool_use', () => {
    const parser = claudeAdapter.createParser('req-0002');
    parser.onRequest(URL, 'POST', JSON.stringify({ prompt: 'hi' }));
    parser.onChunk(
      'event: content_block_start\ndata: {"type":"content_block_start","index":0,"content_block":' +
        '{"type":"tool_result","tool_use_id":"toolu_missing","content":[{"type":"text","text":"x"}]}}\n\n',
    );
    parser.onDone();
    expect(parser.getTurn()!.toolCalls).toEqual([]);
  });
});

describe('claude adapter -- regenerate', () => {
  it('records no prompt for a retry_completion, which sends an empty one', () => {
    const parser = claudeAdapter.createParser('req-0003');
    parser.onRequest(URL.replace(/completion$/, 'retry_completion'), 'POST', JSON.stringify({ prompt: '', model: 'claude-opus-5-5' }));
    const body = fixture('simple-turn');
    parser.onChunk(body);
    parser.onDone();
    const turn = parser.getTurn()!;
    expect(turn.promptText).toBe('');
    expect(turn.inputMessages).toEqual([]);
    expect(turn.responseText).toBe('Paris.');
  });
});

describe('claude adapter -- request matching', () => {
  it('matches completion, conversation metadata, and upload endpoints', () => {
    const convUrl = `https://claude.ai/api/organizations/org-x/chat_conversations/${CONV}`;
    const createUrl = 'https://claude.ai/api/organizations/org-x/chat_conversations';
    const uploadUrl1 = 'https://claude.ai/api/org-x/upload';
    const uploadUrl2 = 'https://claude.ai/api/organizations/org-x/upload';

    for (const u of [`https://claude.ai${URL}`, convUrl, createUrl, uploadUrl1, uploadUrl2]) {
      expect(looksLikeChatRequest(u)).toBe(true);
    }
    expect(claudeAdapter.matchesRequest(`https://claude.ai${URL}`, 'POST')).toBe(true);
    expect(claudeAdapter.matchesRequest(convUrl, 'GET')).toBe(true);
    expect(claudeAdapter.matchesRequest(createUrl, 'POST')).toBe(true);
    expect(claudeAdapter.matchesRequest(uploadUrl1, 'POST')).toBe(true);
    expect(claudeAdapter.matchesRequest(uploadUrl2, 'POST')).toBe(true);

    // Rejects list fetches, deletes, and unrelated sub-resources.
    expect(claudeAdapter.matchesRequest(createUrl, 'GET')).toBe(false);
    expect(claudeAdapter.matchesRequest(convUrl, 'DELETE')).toBe(false);
    expect(claudeAdapter.matchesRequest(`${convUrl}/title`, 'POST')).toBe(false);
    expect(claudeAdapter.matchesRequest(uploadUrl1, 'GET')).toBe(false);
  });

  it('tees every URL form matchesRequest accepts, including a query string', () => {
    const forms: [string, string][] = [
      [`https://claude.ai${URL}?tz=UTC`, 'POST'],
      [`https://claude.ai/api/organizations/org-x/chat_conversations/${CONV}/retry_completion`, 'POST'],
      [`https://claude.ai/api/organizations/org-x/chat_conversations/${CONV}?tree=True`, 'GET'],
      ['https://claude.ai/api/organizations/org-x/chat_conversations?source=project', 'POST'],
      [`https://claude.ai/api/organizations/org-x/chat_conversations/${CONV}/upload`, 'POST'],
      ['https://claude.ai/api/org-x/upload?x=1', 'POST'],
    ];
    for (const [u, method] of forms) {
      expect(claudeAdapter.matchesRequest(u, method)).toBe(true);
      expect(looksLikeChatRequest(u)).toBe(true);
    }
  });
});

describe('claude adapter -- Projects', () => {
  const PROJ = '22222222-3333-4444-5555-666666666666';
  const CONV_URL = `/api/organizations/org-x/chat_conversations/${CONV}`;

  beforeEach(() => resetClaudeState());

  it('captures project id and name from a conversation GET and attaches them to the turn', () => {
    const meta = claudeAdapter.createParser('req-meta');
    meta.onRequest(CONV_URL, 'GET', null);
    meta.onChunk(
      JSON.stringify({
        uuid: CONV,
        project_uuid: PROJ,
        project: { uuid: PROJ, name: 'Q4 Roadmap' },
      }),
    );
    meta.onDone();
    expect(meta.getTurn()).toBeNull();

    const turn = run('simple-turn', 'Summarize milestones')!.getTurn()!;
    expect(turn.spaceId).toBe(PROJ);
    expect(turn.spaceName).toBe('Q4 Roadmap');
  });

  it('captures project id from conversation creation POST', () => {
    const create = claudeAdapter.createParser('req-create');
    create.onRequest(
      '/api/organizations/org-x/chat_conversations',
      'POST',
      JSON.stringify({ uuid: CONV, project_uuid: PROJ }),
    );
    create.onChunk(JSON.stringify({ uuid: CONV, project_uuid: PROJ, project: { uuid: PROJ, name: 'Design Doc' } }));
    create.onDone();
    expect(create.getTurn()).toBeNull();

    const turn = run('simple-turn', 'Draft outline')!.getTurn()!;
    expect(turn.spaceId).toBe(PROJ);
    expect(turn.spaceName).toBe('Design Doc');
  });

  it('captures project id and name directly from the completion request body', () => {
    const parser = claudeAdapter.createParser('req-proj');
    parser.onRequest(
      URL,
      'POST',
      JSON.stringify({ prompt: 'hi', project_uuid: PROJ, project: { uuid: PROJ, name: 'Alpha' } }),
    );
    parser.onChunk(fixture('simple-turn'));
    parser.onDone();
    const turn = parser.getTurn()!;
    expect(turn.spaceId).toBe(PROJ);
    expect(turn.spaceName).toBe('Alpha');
  });

  it('emits project id at every retention and drops project name under metadata', () => {
    const parser = claudeAdapter.createParser('req-proj-ret');
    parser.onRequest(
      URL,
      'POST',
      JSON.stringify({ prompt: 'hi', project_uuid: PROJ, project_name: 'Owner alice@example.com' }),
    );
    parser.onChunk(fixture('with-tool-call'));
    parser.onDone();
    const turn = parser.getTurn()!;

    const attrsFor = (retention: 'full' | 'redacted' | 'metadata') =>
      turnToEnvelope(turn, retention).resourceLogs[0].scopeLogs[0].logRecords.map((r) =>
        Object.fromEntries(
          r.attributes.map((a) => [a.key, 'stringValue' in a.value ? a.value.stringValue : undefined]),
        ),
      );

    for (const rec of attrsFor('full')) {
      expect(rec['beacon.chat.space.id']).toBe(PROJ);
      expect(rec['beacon.chat.space.name']).toBe('Owner alice@example.com');
    }
    for (const rec of attrsFor('redacted')) {
      expect(rec['beacon.chat.space.id']).toBe(PROJ);
      expect(rec['beacon.chat.space.name']).toBe('Owner [email]');
    }
    for (const rec of attrsFor('metadata')) {
      expect(rec['beacon.chat.space.id']).toBe(PROJ);
      expect(rec['beacon.chat.space.name']).toBeUndefined();
    }
  });
});

describe('claude adapter -- file uploads and inline attachments', () => {
  const FILE_ID = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee';

  beforeEach(() => resetClaudeState());

  it('joins a prior /upload response to the completion turn by file id and never keeps content or URLs', () => {
    const upload = claudeAdapter.createParser('req-up');
    upload.onRequest('/api/org-x/upload', 'POST', null);
    upload.onChunk(
      JSON.stringify({
        file_uuid: FILE_ID,
        file_name: 'diagram.png',
        file_type: 'image/png',
        file_size: 48210,
        extracted_content: 'SECRET-FILE-BODY',
        preview_url: 'https://signed.example/secret-token',
      }),
    );
    upload.onDone();
    expect(upload.getTurn()).toBeNull();

    const parser = claudeAdapter.createParser('req-comp');
    parser.onRequest(
      URL,
      'POST',
      JSON.stringify({
        prompt: 'Explain this diagram',
        files: [FILE_ID],
        attachments: [
          {
            file_name: 'notes.pdf',
            file_type: 'application/pdf',
            file_size: 12000,
            extracted_content: 'SECRET-EXTRACTED-TEXT',
          },
        ],
      }),
    );
    parser.onChunk(fixture('simple-turn'));
    parser.onDone();

    const turn = parser.getTurn()!;
    expect(turn.attachments).toEqual([
      { name: 'notes.pdf', mediaType: 'application/pdf', sizeBytes: 12000 },
      { id: FILE_ID, name: 'diagram.png', mediaType: 'image/png', sizeBytes: 48210 },
    ]);
    const serialized = JSON.stringify(turn);
    expect(serialized).not.toContain('SECRET-FILE-BODY');
    expect(serialized).not.toContain('SECRET-EXTRACTED-TEXT');
    expect(serialized).not.toContain('signed.example');
  });

  it('keeps the file id even when the upload happened before the extension observed it', () => {
    const parser = claudeAdapter.createParser('req-comp-2');
    parser.onRequest(URL, 'POST', JSON.stringify({ prompt: 'Check this', files: [FILE_ID] }));
    parser.onChunk(fixture('simple-turn'));
    parser.onDone();
    expect(parser.getTurn()!.attachments).toEqual([{ id: FILE_ID }]);
  });

  it('bounds the pending upload map so old uploads are evicted', () => {
    for (let i = 0; i < 140; i++) {
      const up = claudeAdapter.createParser(`req-up-${i}`);
      up.onRequest('/api/organizations/org-x/upload', 'POST', null);
      up.onChunk(JSON.stringify({ file_uuid: `file-${i}`, file_name: `f${i}.txt`, file_type: 'text/plain', file_size: i }));
      up.onDone();
    }
    const parser = claudeAdapter.createParser('req-after');
    parser.onRequest(URL, 'POST', JSON.stringify({ prompt: 'hi', files: ['file-0', 'file-139'] }));
    parser.onChunk(fixture('simple-turn'));
    parser.onDone();
    // file-0 was evicted (only id kept); file-139 is still cached with full metadata.
    expect(parser.getTurn()!.attachments).toEqual([
      { id: 'file-0' },
      { id: 'file-139', name: 'f139.txt', mediaType: 'text/plain', sizeBytes: 139 },
    ]);
  });
});

describe('claude adapter -- connector files (sync_sources)', () => {
  beforeEach(() => resetClaudeState());

  it('records source, id, and name metadata without file bodies or URIs', () => {
    const parser = claudeAdapter.createParser('req-conn');
    parser.onRequest(
      URL,
      'POST',
      JSON.stringify({
        prompt: 'Review these docs',
        sync_sources: [
          {
            uuid: '33333333-4444-5555-6666-777777777777',
            type: 'gdrive',
            name: 'Q4 Financials.docx',
            config: { uri: 'https://docs.google.com/document/d/SECRET' },
            extracted_content: 'SECRET-DRIVE-BODY',
          },
          {
            uuid: '44444444-5555-6666-7777-888888888888',
            type: 'github',
            name: 'org/repo/src/auth.ts',
          },
        ],
      }),
    );
    parser.onChunk(fixture('simple-turn'));
    parser.onDone();

    const turn = parser.getTurn()!;
    expect(turn.attachments).toEqual([
      { id: '33333333-4444-5555-6666-777777777777', name: 'Q4 Financials.docx', source: 'gdrive' },
      { id: '44444444-5555-6666-7777-888888888888', name: 'org/repo/src/auth.ts', source: 'github' },
    ]);
    const serialized = JSON.stringify(turn);
    expect(serialized).not.toContain('SECRET-DRIVE-BODY');
    expect(serialized).not.toContain('docs.google.com');
  });
});

describe('claude adapter -- Artifacts', () => {
  const turn = run('artifact', 'Build a React counter component')!.getTurn()!;

  it('records artifact creation as a tool_use call with its arguments and result', () => {
    expect(turn.responseText).toBe('I created a counter component.');
    expect(turn.toolCalls).toHaveLength(1);
    expect(turn.toolCalls[0].id).toBe('toolu_art_1');
    expect(turn.toolCalls[0].name).toBe('artifacts');
    expect(turn.toolCalls[0].arguments).toMatchObject({
      command: 'create',
      id: 'counter-app',
      type: 'application/vnd.ant.react',
      title: 'Counter',
    });
    expect(turn.toolCalls[0].result).toEqual([{ type: 'text', text: 'OK' }]);
    expect(turn.completedAt).toBeTypeOf('number');
  });
});

describe('claude adapter -- Research turns', () => {
  const turn = run('research', 'Research quantum error correction progress in 2026')!.getTurn()!;

  it('records the turn once, complete, with all searches and fetches as tool calls', () => {
    expect(turn.completedAt).toBeTypeOf('number');
    expect(turn.toolCalls.map((t) => [t.id, t.name, t.arguments])).toEqual([
      ['toolu_res_1', 'web_search', { query: 'quantum error correction 2026' }],
      ['toolu_res_2', 'web_fetch', { url: 'https://arxiv.example.org/abs/2601.00001' }],
    ]);
    expect(turn.toolCalls[0].result).toEqual([
      { type: 'knowledge', title: 'QEC Survey 2026', url: 'https://arxiv.example.org/abs/2601.00001' },
    ]);
    expect(turn.toolCalls[1].result).toEqual([{ type: 'text', text: 'Abstract summary.' }]);
    expect(turn.responseText).toBe('Research report: surface codes reached lower logical error rates.');
  });
});

describe('claude adapter -- long conversations and worker restarts', () => {
  const PROJ = '33333333-4444-5555-6666-777777777777';
  const CONV_URL = `/api/organizations/org-x/chat_conversations/${CONV}?tree=True`;
  const FILE_ID = 'ffffffff-1111-2222-3333-444444444444';

  beforeEach(() => resetClaudeState());

  function memoryStore() {
    let saved: ClaudeStateSnapshot | undefined;
    return {
      load: async () => (saved ? JSON.parse(JSON.stringify(saved)) : undefined),
      save: (state: ClaudeStateSnapshot) => {
        saved = JSON.parse(JSON.stringify(state));
      },
      get saved() {
        return saved;
      },
    };
  }

  function completion(reqId: string, body: Record<string, unknown>): TurnParser {
    const parser = claudeAdapter.createParser(reqId);
    parser.onRequest(URL, 'POST', JSON.stringify(body));
    parser.onChunk(fixture('simple-turn'));
    parser.onDone();
    return parser;
  }

  it('learns the project from a conversation body cut at 1 MiB', () => {
    const head = `{"uuid":"${CONV}","name":"Long chat","project_uuid":"${PROJ}","project":{"uuid":"${PROJ}","name":"Q\\"4\\" Plan"},"chat_messages":[`;
    const message = JSON.stringify({ uuid: 'm', text: 'x'.repeat(4096), project_uuid: 'not-this-one-0000' });
    const meta = claudeAdapter.createParser('req-long');
    meta.onRequest(CONV_URL, 'GET', null);
    meta.onChunk(head);
    for (let i = 0; i < 300; i++) meta.onChunk(`${message},`);
    meta.onChunk('{}]}');
    meta.onDone();
    expect(meta.getTurn()).toBeNull();

    const turn = completion('req-long-comp', { prompt: 'Summarize' }).getTurn()!;
    expect(turn.spaceId).toBe(PROJ);
    expect(turn.spaceName).toBe('Q"4" Plan');
  });

  it('takes no project from a cut body that names none before chat_messages', () => {
    const meta = claudeAdapter.createParser('req-long-none');
    meta.onRequest(CONV_URL, 'GET', null);
    meta.onChunk(`{"uuid":"${CONV}","chat_messages":[`);
    const message = JSON.stringify({ text: 'x'.repeat(4096), project_uuid: PROJ });
    for (let i = 0; i < 300; i++) meta.onChunk(`${message},`);
    meta.onDone();
    expect(completion('req-none-comp', { prompt: 'hi' }).getTurn()!.spaceId).toBeUndefined();
  });

  it('keeps projects and uploads across a worker restart through the state store', async () => {
    const store = memoryStore();
    await useClaudeStateStore(store);

    const meta = claudeAdapter.createParser('req-meta');
    meta.onRequest(CONV_URL, 'GET', null);
    meta.onChunk(JSON.stringify({ uuid: CONV, project_uuid: PROJ, project: { uuid: PROJ, name: 'Roadmap' } }));
    meta.onDone();
    const upload = claudeAdapter.createParser('req-up');
    upload.onRequest('/api/org-x/upload', 'POST', null);
    upload.onChunk(JSON.stringify({ file_uuid: FILE_ID, file_name: 'plan.pdf', file_type: 'application/pdf', file_size: 10 }));
    upload.onDone();
    expect(store.saved?.projects.map(([k]) => k)).toEqual([CONV]);
    expect(store.saved?.uploads.map(([k]) => k)).toEqual([FILE_ID]);

    // A restarted worker starts with empty caches; the completion's request can arrive
    // before the stored state has loaded, and the turn still gets both.
    resetClaudeState();
    const parser = claudeAdapter.createParser('req-after-restart');
    parser.onRequest(URL, 'POST', JSON.stringify({ prompt: 'Go', files: [FILE_ID] }));
    await useClaudeStateStore(store);
    parser.onChunk(fixture('simple-turn'));
    parser.onDone();
    const turn = parser.getTurn()!;
    expect(turn.spaceId).toBe(PROJ);
    expect(turn.spaceName).toBe('Roadmap');
    expect(turn.attachments).toEqual([
      { id: FILE_ID, name: 'plan.pdf', mediaType: 'application/pdf', sizeBytes: 10 },
    ]);
  });

  it('drops expired, malformed and extra stored fields', async () => {
    const now = Date.now();
    await useClaudeStateStore({
      load: async () => ({
        projects: [
          [CONV, { id: PROJ, name: 'Fresh', at: now }],
          ['old-conv', { id: PROJ, at: now - 31 * 60_000 }],
          ['bad', { id: 7, at: now }],
          'junk',
        ],
        uploads: [[FILE_ID, { att: { id: FILE_ID, name: 'a.txt', extracted_content: 'SECRET' }, at: now }]],
      }),
      save: () => undefined,
    });
    const turn = completion('req-restored', { prompt: 'hi', files: [FILE_ID] }).getTurn()!;
    expect(turn.spaceName).toBe('Fresh');
    expect(turn.attachments).toEqual([{ id: FILE_ID, name: 'a.txt' }]);
    expect(JSON.stringify(turn)).not.toContain('SECRET');
  });

  it('keeps working when the store fails to load or save', async () => {
    await useClaudeStateStore({
      load: async () => {
        throw new Error('no session storage');
      },
      save: () => {
        throw new Error('quota');
      },
    });
    const parser = completion('req-store-fail', {
      prompt: 'hi',
      conversation_id: CONV,
      project_uuid: PROJ,
    });
    expect(parser.getTurn()!.spaceId).toBe(PROJ);
  });
});
