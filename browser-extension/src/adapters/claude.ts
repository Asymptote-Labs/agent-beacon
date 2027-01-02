// Claude (claude.ai) adapter. Parses the streamed response into a ChatTurn.
//
// claude.ai streams Server-Sent Events whose `data:` payloads are Anthropic
// streaming objects keyed by `type`:
//   message_start { message: { model, usage:{input_tokens, cache_creation_input_tokens, cache_read_input_tokens,
//                   cache_creation?:{ephemeral_5m_input_tokens, ephemeral_1h_input_tokens}} } }
//   content_block_start { index, content_block:{ type:'text'|'tool_use', id?, name? } }
//   content_block_delta { index, delta:{ type:'text_delta', text } | { type:'input_json_delta', partial_json } }
//   content_block_stop { index }
//   message_delta { delta:{ stop_reason }, usage:{ output_tokens, ...possibly the input counts again } }
//   message_stop
// A legacy shape ({ completion: "…delta" }) is also tolerated.
//
// claude.ai adds blocks of its own: `tool_result` (content_block_start carrying
// tool_use_id and the whole result as `content`, for tools it runs server side),
// `thinking` with thinking_summary_delta, and citation deltas on text blocks,
// plus `ping` and `message_limit` events. As of October 2026 it sends no
// `usage` at all. The request body is {prompt, model, ...}, sent gzip-compressed;
// the interceptor decompresses it (src/interceptor/request-body.ts).
//
// The exact claude.ai envelope must be confirmed against recorded live traffic
// (the live-smoke drift alarm exists for exactly this); the parser is written
// defensively so minor wrapping differences degrade gracefully.

import type { Attachment, ChatTurn, Msg, ToolCall } from '../shared/types.js';
import { registerAdapter, type SiteAdapter, type TurnParser } from './adapter.js';
import { SSEParser } from './sse.js';
import { turnId } from '../shared/ids.js';

const CACHE_MAX = 128;
const CACHE_TTL_MS = 30 * 60_000;
const MAX_META_BYTES = 1024 * 1024;

interface ProjectMeta {
  id: string;
  name?: string;
  at: number;
}

/** Project id/name keyed by conversation uuid, learned from conversation fetch/create responses. */
const conversationProjects = new Map<string, ProjectMeta>();
/** Uploaded file metadata keyed by file uuid, learned from /upload responses before the prompt. */
const pendingUploads = new Map<string, { att: Attachment; at: number }>();

function pruneMap<V extends { at: number }>(map: Map<string, V>, now: number): void {
  for (const [k, v] of map) {
    if (now - v.at > CACHE_TTL_MS) map.delete(k);
  }
  while (map.size >= CACHE_MAX) {
    map.delete(map.keys().next().value as string);
  }
}

function rememberProject(convId: string, projectId: string, projectName?: string): void {
  if (!convId || !projectId) return;
  const now = Date.now();
  pruneMap(conversationProjects, now);
  const existing = conversationProjects.get(convId);
  conversationProjects.delete(convId);
  conversationProjects.set(convId, {
    id: projectId,
    name: projectName || existing?.name,
    at: now,
  });
  persistState();
}

function lookupProject(convId: string): { id: string; name?: string } | undefined {
  if (!convId) return undefined;
  const entry = conversationProjects.get(convId);
  if (!entry) return undefined;
  if (Date.now() - entry.at > CACHE_TTL_MS) {
    conversationProjects.delete(convId);
    return undefined;
  }
  return { id: entry.id, name: entry.name };
}

function rememberUpload(att: Attachment): void {
  if (!att.id) return;
  const now = Date.now();
  pruneMap(pendingUploads, now);
  pendingUploads.delete(att.id);
  pendingUploads.set(att.id, { att, at: now });
  persistState();
}

function lookupUpload(id: string): Attachment | undefined {
  const entry = pendingUploads.get(id);
  if (!entry) return undefined;
  if (Date.now() - entry.at > CACHE_TTL_MS) {
    pendingUploads.delete(id);
    return undefined;
  }
  return entry.att;
}

// The two caches must outlive a service-worker restart: MV3 stops an idle worker after about
// 30 s, and a Project chat is often opened (conversation GET) or a file attached (upload) well
// before the prompt is sent. The adapter stays free of extension APIs; the worker hands it a
// store backed by storage.session (`useClaudeStateStore`), which keeps the same TTL and size
// bounds and is cleared when the browser closes.

/** Persisted shape of the caches: [key, value] pairs, oldest first. */
export interface ClaudeStateSnapshot {
  projects: [string, ProjectMeta][];
  uploads: [string, { att: Attachment; at: number }][];
}

export interface ClaudeStateStore {
  load(): Promise<unknown>;
  save(state: ClaudeStateSnapshot): Promise<void> | void;
}

export const CLAUDE_STATE_KEY = 'claude_adapter_state';

let stateStore: ClaudeStateStore | undefined;

/**
 * Persist the caches through `store` and merge what it already holds. Returns when the
 * stored state has been merged (or failed to load); lookups made before then see only what
 * this worker learned itself, and `getTurn` looks again.
 */
export function useClaudeStateStore(store: ClaudeStateStore | undefined): Promise<void> {
  stateStore = store;
  if (!store) return Promise.resolve();
  return store.load().then(restoreState, () => undefined);
}

function persistState(): void {
  if (!stateStore) return;
  const snapshot: ClaudeStateSnapshot = {
    projects: [...conversationProjects],
    uploads: [...pendingUploads],
  };
  try {
    void Promise.resolve(stateStore.save(snapshot)).catch(() => undefined);
  } catch {
    // A failed write only costs the cache after a restart.
  }
}

function restoreState(raw: unknown): void {
  if (!raw || typeof raw !== 'object') return;
  const now = Date.now();
  const { projects, uploads } = raw as { projects?: unknown; uploads?: unknown };
  const merge = <V extends { at: number }>(
    map: Map<string, V>,
    entries: unknown,
    valid: (v: any) => v is V,
  ): void => {
    if (!Array.isArray(entries)) return;
    // Entries learned by this worker are newer than anything stored before it started.
    const learned = [...map];
    map.clear();
    for (const e of entries) {
      if (!Array.isArray(e) || typeof e[0] !== 'string' || !e[0] || !valid(e[1])) continue;
      if (now - e[1].at > CACHE_TTL_MS || e[1].at > now) continue;
      map.delete(e[0]);
      map.set(e[0], e[1]);
    }
    for (const [k, v] of learned) {
      map.delete(k);
      map.set(k, v);
    }
    while (map.size > CACHE_MAX) map.delete(map.keys().next().value as string);
  };
  merge(conversationProjects, projects, isProjectMeta);
  merge(pendingUploads, uploads, isUploadEntry);
}

function isProjectMeta(v: any): v is ProjectMeta {
  return (
    !!v &&
    typeof v === 'object' &&
    typeof v.id === 'string' &&
    v.id.length > 0 &&
    (v.name === undefined || typeof v.name === 'string') &&
    typeof v.at === 'number' &&
    Number.isFinite(v.at)
  );
}

function isUploadEntry(v: any): v is { att: Attachment; at: number } {
  if (!v || typeof v !== 'object' || typeof v.at !== 'number' || !Number.isFinite(v.at)) return false;
  const a = v.att;
  if (!a || typeof a !== 'object' || typeof a.id !== 'string' || !a.id) return false;
  // Keep only the fields an Attachment has, so a stored value cannot add anything else.
  const att: Attachment = { id: a.id };
  for (const k of ['name', 'mediaType', 'source'] as const) {
    if (typeof a[k] === 'string' && a[k]) att[k] = a[k];
  }
  const size = nonNegInt(a.sizeBytes);
  if (size !== undefined) att.sizeBytes = size;
  v.att = att;
  return true;
}

/** Test hook: clear cached conversation projects and pending uploads, and drop the store. */
export function resetClaudeState(): void {
  conversationProjects.clear();
  pendingUploads.clear();
  stateStore = undefined;
}

class ClaudeParser implements TurnParser {
  private sse = new SSEParser();
  private mode: 'completion' | 'conversation' | 'upload' = 'completion';
  private jsonBuf = '';
  private sessionId = '';
  private spaceId?: string;
  private spaceName?: string;
  private model?: string;
  private promptText = '';
  private inputMessages: Msg[] = [];
  private attachments: Attachment[] = [];
  /** The request's attachment fields, resolved again in getTurn against uploads restored since. */
  private attachmentFields?: { attachments?: unknown; files?: unknown; sync_sources?: unknown };
  private responseText = '';
  private inputTokens?: number;
  private outputTokens?: number;
  private cacheCreationInputTokens?: number;
  private cacheCreation1hInputTokens?: number;
  private cacheReadInputTokens?: number;
  private startedAt = Date.now();
  private completedAt?: number;
  private reqId: string;
  /** Stable per-turn id from message_start; used for turnId so ids don't collide
   *  across service-worker restarts (which reset the reqId counter). */
  private messageId = '';
  // tool_use blocks keyed by content-block index.
  private blocks = new Map<
    number,
    { type: string; tool?: ToolCall; initialInput?: unknown; argBuf: string }
  >();

  constructor(reqId: string) {
    this.reqId = reqId;
  }

  onRequest(url: string, method: string, body: string | null): void {
    if (isUploadUrl(url, method)) {
      this.mode = 'upload';
      return;
    }
    if (isConversationMetaUrl(url, method)) {
      this.mode = 'conversation';
      this.sessionId = conversationIdFromUrl(url) ?? '';
      if (body && method.toUpperCase() === 'POST') {
        try {
          const parsed = JSON.parse(body);
          const convId = nonEmptyStr(parsed?.uuid) ?? this.sessionId;
          const proj = extractProject(parsed);
          if (convId && proj) rememberProject(convId, proj.id, proj.name);
        } catch {
          // Ignore non-JSON body.
        }
      }
      return;
    }

    this.sessionId = conversationIdFromUrl(url) ?? this.sessionId;
    if (body) {
      try {
        const parsed = JSON.parse(body);
        const { text, messages } = extractPrompt(parsed);
        this.promptText = text;
        this.inputMessages = messages;
        if (typeof parsed?.model === 'string') this.model = parsed.model;
        if (typeof parsed?.conversation_id === 'string' && !this.sessionId)
          this.sessionId = parsed.conversation_id;
        const proj = extractProject(parsed);
        if (proj) {
          this.spaceId = proj.id;
          this.spaceName = proj.name;
          if (this.sessionId) rememberProject(this.sessionId, proj.id, proj.name);
        }
        if (parsed && typeof parsed === 'object') {
          this.attachmentFields = {
            attachments: parsed.attachments,
            files: parsed.files,
            sync_sources: parsed.sync_sources,
          };
          this.attachments = extractAttachments(this.attachmentFields);
        }
      } catch {
        // Non-JSON body — leave prompt empty; DOM fallback may fill it later.
      }
    }
    if (!this.spaceId && this.sessionId) {
      const cached = lookupProject(this.sessionId);
      if (cached) {
        this.spaceId = cached.id;
        this.spaceName = cached.name;
      }
    }
  }

  metadataOnly(): boolean {
    return this.mode !== 'completion';
  }

  onChunk(chunk: string): void {
    if (this.mode !== 'completion') {
      if (this.jsonBuf.length < MAX_META_BYTES) {
        this.jsonBuf += chunk.slice(0, MAX_META_BYTES - this.jsonBuf.length);
      }
      return;
    }
    for (const evt of this.sse.push(chunk)) this.handle(evt.data);
  }

  onDone(): void {
    if (this.mode === 'conversation') {
      this.consumeConversationMeta();
      return;
    }
    if (this.mode === 'upload') {
      this.consumeUploadMeta();
      return;
    }
    for (const evt of this.sse.flush()) this.handle(evt.data);
    if (this.completedAt == null) this.completedAt = undefined; // stayed partial
  }

  private consumeConversationMeta(): void {
    if (!this.jsonBuf) return;
    try {
      const parsed = JSON.parse(this.jsonBuf);
      const convId = nonEmptyStr(parsed?.uuid) ?? this.sessionId;
      const proj = extractProject(parsed);
      if (convId && proj) rememberProject(convId, proj.id, proj.name);
    } catch {
      // A long conversation's body is cut at MAX_META_BYTES and no longer parses. Its
      // top-level fields come before `chat_messages`, so read the project from the start.
      const proj = projectFromPrefix(this.jsonBuf);
      if (this.sessionId && proj) rememberProject(this.sessionId, proj.id, proj.name);
    }
  }

  private consumeUploadMeta(): void {
    if (!this.jsonBuf) return;
    try {
      const parsed = JSON.parse(this.jsonBuf);
      const items = Array.isArray(parsed) ? parsed : [parsed];
      for (const item of items) {
        const att = parseUploadObject(item);
        if (att?.id) rememberUpload(att);
      }
    } catch {
      // Ignore truncated or non-JSON upload responses.
    }
  }

  private handle(data: string): void {
    if (!data || data === '[DONE]') return;
    let obj: any;
    try {
      obj = JSON.parse(data);
    } catch {
      return;
    }

    if (obj == null || typeof obj !== 'object') return;

    // Legacy delta shape.
    if (typeof obj.completion === 'string' && obj.type == null) {
      this.responseText += obj.completion;
      if (obj.stop_reason) this.completedAt = Date.now();
      return;
    }

    switch (obj.type) {
      case 'message_start': {
        const m = obj.message ?? {};
        if (typeof m.model === 'string') this.model = m.model;
        // The completion/message id is a per-turn id — capture it for turnId,
        // but never use it as the conversation/session id (that comes only from
        // the URL/request body; using message.id would mis-correlate turns).
        if (typeof m.uuid === 'string') this.messageId = m.uuid;
        else if (typeof m.id === 'string') this.messageId = m.id;
        this.readUsage(m.usage);
        break;
      }
      case 'content_block_start': {
        const cb = obj.content_block ?? {};
        const entry = { type: cb.type ?? 'text', argBuf: '' } as {
          type: string;
          tool?: ToolCall;
          initialInput?: unknown;
          argBuf: string;
        };
        if (cb.type === 'text' && typeof cb.text === 'string' && cb.text) {
          this.responseText += cb.text;
        } else if (cb.type === 'tool_use') {
          entry.tool = { id: String(cb.id ?? ''), name: String(cb.name ?? '') };
          if (cb.input && typeof cb.input === 'object' && Object.keys(cb.input).length > 0) {
            entry.initialInput = cb.input;
          }
        } else if (cb.type === 'tool_result') {
          // claude.ai runs its tools (web search, weather, connectors) server
          // side and streams each result whole, as its own block naming the
          // tool_use it answers.
          const call = this.toolCall(cb.tool_use_id);
          if (call && cb.content !== undefined) call.result = cb.content;
        }
        this.blocks.set(obj.index ?? this.blocks.size, entry);
        break;
      }
      case 'content_block_delta': {
        const d = obj.delta ?? {};
        if (d.type === 'text_delta' && typeof d.text === 'string') {
          this.responseText += d.text;
        } else if (d.type === 'input_json_delta' && typeof d.partial_json === 'string') {
          const entry = this.blocks.get(obj.index);
          if (entry) entry.argBuf += d.partial_json;
        }
        break;
      }
      case 'message_delta': {
        // output_tokens is read only here. message_start carries a placeholder
        // of 1 rather than a count, so reading it there would report 1 output
        // token for any stream that aborts before message_delta -- worse than
        // the honest "unknown" that leaving it undefined gives.
        if (typeof obj.usage?.output_tokens === 'number') this.outputTokens = obj.usage.output_tokens;
        this.readUsage(obj.usage);
        break;
      }
      case 'message_stop': {
        this.completedAt = Date.now();
        break;
      }
    }
  }

  private toolCall(id: unknown): ToolCall | undefined {
    if (typeof id !== 'string' || id === '') return undefined;
    for (const entry of this.blocks.values()) if (entry.tool?.id === id) return entry.tool;
    return undefined;
  }

  /** Merge the input-side counts of an Anthropic `usage` object into the turn.
   *
   *  Read from both `message_start` and `message_delta` because which of the two
   *  carries them has moved between API versions: they have always been on
   *  `message_start`, and newer streams repeat them on `message_delta`. Each
   *  field is taken independently and only when numeric, so a payload carrying
   *  one of them never clears the others.
   *
   *  The three input counts are disjoint in Anthropic's usage object --
   *  `input_tokens` excludes both cached reads and cache writes -- which is
   *  already the disjointness `gen_ai.usage` requires, so nothing is subtracted
   *  here the way the Codex turn span needs.
   *
   *  output_tokens is deliberately not read here; see the message_delta case. */
  private readUsage(u: any): void {
    if (!u) return;
    if (typeof u.input_tokens === 'number') this.inputTokens = u.input_tokens;
    if (typeof u.cache_creation_input_tokens === 'number')
      this.cacheCreationInputTokens = u.cache_creation_input_tokens;
    // cache_creation breaks the writes down by TTL. Only the one-hour part is
    // kept: it is billed at 2x input against 1.25x for five-minute writes, and
    // the five-minute part is the remainder.
    if (typeof u.cache_creation?.ephemeral_1h_input_tokens === 'number')
      this.cacheCreation1hInputTokens = u.cache_creation.ephemeral_1h_input_tokens;
    if (typeof u.cache_read_input_tokens === 'number')
      this.cacheReadInputTokens = u.cache_read_input_tokens;
  }

  getTurn(): ChatTurn | null {
    if (this.mode !== 'completion') return null;
    if (this.attachmentFields) this.attachments = extractAttachments(this.attachmentFields);
    if (
      !this.responseText &&
      this.blocks.size === 0 &&
      !this.promptText &&
      this.attachments.length === 0
    ) {
      return null;
    }
    const toolCalls: ToolCall[] = [];
    for (const entry of this.blocks.values()) {
      if (entry.tool) {
        let args: unknown = entry.argBuf;
        try {
          args = entry.argBuf ? JSON.parse(entry.argBuf) : entry.initialInput;
        } catch {
          /* keep raw string */
        }
        toolCalls.push({ ...entry.tool, arguments: args });
      }
    }
    // Session id comes only from the conversation id (URL/body). If truly
    // absent, use a clearly-synthetic per-stream id — never the message id.
    const sessionId = this.sessionId || `claude-unknown-${this.reqId}`;
    // Turn key prefers the stable assistant message id; falls back to the
    // interceptor's per-page reqId only when message_start was never seen.
    const turnKey = this.messageId || `r${this.reqId}`;
    if (!this.spaceId && this.sessionId) {
      const cached = lookupProject(this.sessionId);
      if (cached) {
        this.spaceId = cached.id;
        this.spaceName = cached.name;
      }
    }
    return {
      site: 'claude_web',
      sessionId,
      turnId: turnId(sessionId, turnKey),
      requestModel: this.model,
      responseModel: this.model,
      promptText: this.promptText,
      inputMessages: this.inputMessages,
      outputMessages: [{ role: 'assistant', text: this.responseText }],
      responseText: this.responseText,
      toolCalls,
      usage: {
        inputTokens: this.inputTokens,
        outputTokens: this.outputTokens,
        cacheCreationInputTokens: this.cacheCreationInputTokens,
        cacheCreation1hInputTokens: this.cacheCreation1hInputTokens,
        cacheReadInputTokens: this.cacheReadInputTokens,
      },
      startedAt: this.startedAt,
      completedAt: this.completedAt,
      captureMode: 'sse',
      ...(this.spaceId ? { spaceId: this.spaceId } : {}),
      ...(this.spaceName ? { spaceName: this.spaceName } : {}),
      ...(this.attachments.length > 0 ? { attachments: this.attachments } : {}),
    };
  }
}

function nonEmptyStr(v: unknown): string | undefined {
  return typeof v === 'string' && v.length > 0 ? v : undefined;
}

function nonNegInt(v: unknown): number | undefined {
  return typeof v === 'number' && Number.isFinite(v) && v >= 0 ? Math.trunc(v) : undefined;
}

/**
 * Project id and name from the start of a conversation body that did not parse (cut at
 * MAX_META_BYTES). Reads only what precedes `chat_messages`, so text inside a message that
 * happens to mention project_uuid is never taken for the conversation's project.
 */
function projectFromPrefix(text: string): { id: string; name?: string } | undefined {
  const cut = text.indexOf('"chat_messages"');
  const head = cut >= 0 ? text.slice(0, cut) : text;
  const id =
    /"project_uuid"\s*:\s*"([0-9a-f-]{16,})"/i.exec(head)?.[1] ??
    /"project"\s*:\s*\{[^{}]*?"uuid"\s*:\s*"([0-9a-f-]{16,})"/i.exec(head)?.[1];
  if (!id) return undefined;
  let name: string | undefined;
  const lit = /"project"\s*:\s*\{[^{}]*?"name"\s*:\s*("(?:[^"\\]|\\.)*")/.exec(head)?.[1];
  if (lit) {
    try {
      name = nonEmptyStr(JSON.parse(lit));
    } catch {
      name = undefined;
    }
  }
  return { id, name };
}

function extractProject(obj: any): { id: string; name?: string } | undefined {
  if (!obj || typeof obj !== 'object') return undefined;
  const id = nonEmptyStr(obj.project_uuid) ?? nonEmptyStr(obj.project?.uuid);
  if (!id) return undefined;
  const name = nonEmptyStr(obj.project?.name) ?? nonEmptyStr(obj.project_name);
  return { id, name };
}

/** Parse one attachment or upload metadata object. Never reads extracted_content or URLs. */
function parseUploadObject(item: any): Attachment | undefined {
  if (!item || typeof item !== 'object') return undefined;
  const id =
    nonEmptyStr(item.file_uuid) ?? nonEmptyStr(item.uuid) ?? nonEmptyStr(item.id);
  const name = nonEmptyStr(item.file_name) ?? nonEmptyStr(item.name);
  const mediaType =
    nonEmptyStr(item.file_type) ??
    nonEmptyStr(item.media_type) ??
    nonEmptyStr(item.mime_type) ??
    nonEmptyStr(item.content_type);
  const sizeBytes =
    nonNegInt(item.file_size) ?? nonNegInt(item.size_bytes) ?? nonNegInt(item.size);
  const source =
    nonEmptyStr(item.source) ??
    nonEmptyStr(item.sync_source?.type) ??
    (typeof item.sync_source === 'string' ? nonEmptyStr(item.sync_source) : undefined);
  if (!id && !name && !mediaType && sizeBytes === undefined && !source) return undefined;
  const att: Attachment = {};
  if (id) att.id = id;
  if (name) att.name = name;
  if (mediaType) att.mediaType = mediaType;
  if (sizeBytes !== undefined) att.sizeBytes = sizeBytes;
  if (source) att.source = source;
  return att;
}

function parseSyncSource(item: any): Attachment | undefined {
  if (!item || typeof item !== 'object') return undefined;
  const source = nonEmptyStr(item.type) ?? nonEmptyStr(item.source);
  const id = nonEmptyStr(item.uuid) ?? nonEmptyStr(item.id);
  const name = nonEmptyStr(item.name) ?? nonEmptyStr(item.file_name);
  const mediaType = nonEmptyStr(item.media_type) ?? nonEmptyStr(item.file_type);
  const sizeBytes = nonNegInt(item.size_bytes) ?? nonNegInt(item.file_size);
  if (!source && !id && !name) return undefined;
  const att: Attachment = {};
  if (id) att.id = id;
  if (name) att.name = name;
  if (mediaType) att.mediaType = mediaType;
  if (sizeBytes !== undefined) att.sizeBytes = sizeBytes;
  if (source) att.source = source;
  return att;
}

function extractAttachments(body: any): Attachment[] {
  if (!body || typeof body !== 'object') return [];
  const out: Attachment[] = [];
  const byId = new Map<string, Attachment>();

  const add = (att: Attachment | undefined): void => {
    if (!att) return;
    if (att.id) {
      const existing = byId.get(att.id);
      if (existing) {
        if (!existing.name && att.name) existing.name = att.name;
        if (!existing.mediaType && att.mediaType) existing.mediaType = att.mediaType;
        if (existing.sizeBytes === undefined && att.sizeBytes !== undefined)
          existing.sizeBytes = att.sizeBytes;
        if (!existing.source && att.source) existing.source = att.source;
        return;
      }
      byId.set(att.id, att);
    }
    out.push(att);
  };

  if (Array.isArray(body.attachments)) {
    for (const item of body.attachments) add(parseUploadObject(item));
  }

  if (Array.isArray(body.files)) {
    for (const f of body.files) {
      if (typeof f === 'string' && f) {
        const cached = lookupUpload(f);
        add(cached ? { ...cached } : { id: f });
      } else if (f && typeof f === 'object') {
        const parsed = parseUploadObject(f);
        if (parsed?.id) {
          const cached = lookupUpload(parsed.id);
          add(cached ? { ...cached, ...parsed } : parsed);
        } else {
          add(parsed);
        }
      }
    }
  }

  if (Array.isArray(body.sync_sources)) {
    for (const s of body.sync_sources) add(parseSyncSource(s));
  }

  return out;
}

function isCompletionUrl(url: string, method: string): boolean {
  return (
    method.toUpperCase() === 'POST' &&
    /chat_conversations\/.+\/(completion|retry_completion)(?:\?|$)/.test(url)
  );
}

function isConversationMetaUrl(url: string, method: string): boolean {
  const m = method.toUpperCase();
  if (m === 'GET') {
    return /\/api\/organizations\/[^/]+\/chat_conversations\/[0-9a-f-]{16,}(?:\?|$)/i.test(url);
  }
  if (m === 'POST') {
    return /\/api\/organizations\/[^/]+\/chat_conversations(?:\?|$)/i.test(url);
  }
  return false;
}

function isUploadUrl(url: string, method: string): boolean {
  return (
    method.toUpperCase() === 'POST' &&
    (/\/api\/(?:organizations\/[^/]+|[^/]+)\/upload(?:\?|$)/i.test(url) ||
      /chat_conversations\/[0-9a-f-]{16,}\/upload(?:\?|$)/i.test(url))
  );
}

function conversationIdFromUrl(url: string): string | undefined {
  const m = url.match(/chat_conversations\/([0-9a-f-]{16,})/i);
  return m?.[1];
}

/** Pull prompt text + input messages from a variety of request-body shapes. */
function extractPrompt(body: any): { text: string; messages: Msg[] } {
  const messages: Msg[] = [];
  let text = '';
  if (typeof body?.prompt === 'string') {
    // A retry_completion (regenerate) sends an empty prompt: no new message.
    text = body.prompt;
    if (text) messages.push({ role: 'user', text });
  } else if (Array.isArray(body?.messages)) {
    for (const m of body.messages) {
      const t = coerceContent(m?.content);
      messages.push({ role: normalizeRole(m?.role), text: t });
      if (m?.role === 'user') text = t;
    }
  }
  return { text, messages };
}

function coerceContent(content: unknown): string {
  if (typeof content === 'string') return content;
  if (Array.isArray(content)) {
    return content
      .map((p: any) => (typeof p === 'string' ? p : typeof p?.text === 'string' ? p.text : ''))
      .join('');
  }
  return '';
}

function normalizeRole(role: unknown): Msg['role'] {
  return role === 'assistant' || role === 'system' || role === 'tool' ? role : 'user';
}

export const claudeAdapter: SiteAdapter = {
  name: 'claude_web',
  matchesHost: (host) => host === 'claude.ai' || host.endsWith('.claude.ai'),
  matchesRequest: (url, method) =>
    isCompletionUrl(url, method) ||
    isConversationMetaUrl(url, method) ||
    isUploadUrl(url, method),
  createParser: (reqId) => new ClaudeParser(reqId),
};

registerAdapter(claudeAdapter);
