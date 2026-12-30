// Mistral Le Chat (chat.mistral.ai) adapter.
//
// Le Chat streams replies over `fetch` from POST https://chat.mistral.ai/api/chat.
// Initial turns create the chat via POST /api/trpc/message.newChat?batch=1 with
// {"0":{"json":{"content":[{"type":"text","text":"<prompt>"}]}}}, returning
// [{"result":{"data":{"json":{"chatId":"<id>","messages":{...}}}}}], and then
// POST /api/chat with {"chatId":"<id>","mode":"start",...}. Follow-up turns POST
// /api/chat with {"chatId":"<id>","mode":"append","messageInput":"<prompt>",...}.
//
// The /api/chat response is line-delimited channel-prefixed JSON (`<id>:<json>\n`),
// where message frames carry RFC-6902-style patches against the assistant message:
//   15:{"json":{"type":"message","messageId":"<id>","messageVersion":0,"patches":[...]}}
// with patches such as:
//   {"op":"replace","path":"/","value":{"role":"assistant","id":"<id>","model":"..."}}
//   {"op":"replace","path":"/contentChunks","value":[{"type":"text","text":"..."}]}
//   {"op":"append","path":"/contentChunks/0/text","value":"..."}
//   {"op":"replace","path":"/generationStatus","value":"success"}
//
// The current fixtures are synthetic (fixtures/mistral/README.md), derived from
// documented Le Chat web clients rather than a live recording. Replace them with
// `tools/record-fixtures.ts` captures when a live account recording is available.
// The parser degrades gracefully: unknown shapes yield a turn with what was parsed
// and never throw.
//
// Privacy: only prompt text, assistant reply text, chatId, messageId, model and
// explicitly named tool calls are read. `stableAnonymousIdentifier`, cookies,
// auth/CSRF tokens, `clientPromptData`, account ids, emails and raw request bodies
// are never copied into a turn.

import type { ChatTurn, Msg, ToolCall } from '../shared/types.js';
import { registerAdapter, type SiteAdapter, type TurnParser } from './adapter.js';
import { turnId } from '../shared/ids.js';

const CHAT_PATH = /^\/api\/chat$/;
const TRPC_PREFIX = '/api/trpc/';
const MAX_PENDING_PROMPTS = 64;
const MAX_NEW_CHAT_RESP_BYTES = 2 * 1024 * 1024;
const MAX_CHUNKS = 10_000;
const CHUNK_INDEX_PATH = /^\/contentChunks\/(\d+)$/;
const CHUNK_TEXT_PATH = /^\/contentChunks\/(\d+)\/text$/;

function newChatBatchIndex(pathname: string): number {
  if (!pathname.startsWith(TRPC_PREFIX)) return -1;
  return pathname.slice(TRPC_PREFIX.length).split(',').indexOf('message.newChat');
}

interface ContentChunk {
  type: string;
  text: string;
  id?: string;
  name?: string;
  arguments?: unknown;
  result?: unknown;
}

interface PendingPrompt {
  promptText: string;
  model?: string;
}

/** Prompts sent on POST /api/trpc/message.newChat waiting for their matching POST /api/chat. */
const pendingPrompts = new Map<string, PendingPrompt>();

function rememberPrompt(chatId: string, prompt: PendingPrompt): void {
  if (!chatId || !prompt.promptText) return;
  if (pendingPrompts.size >= MAX_PENDING_PROMPTS) {
    const oldest = pendingPrompts.keys().next().value;
    if (oldest !== undefined) pendingPrompts.delete(oldest);
  }
  pendingPrompts.set(chatId, prompt);
}

function claimPrompt(chatId: string): PendingPrompt | undefined {
  if (!chatId) return undefined;
  const found = pendingPrompts.get(chatId);
  if (found) pendingPrompts.delete(chatId);
  return found;
}

/** Exposed for unit tests to clear cross-request correlation state. */
export function resetMistralPendingPrompts(): void {
  pendingPrompts.clear();
}

type RequestKind = 'none' | 'chat' | 'new_chat';

class MistralParser implements TurnParser {
  private readonly startedAt = Date.now();
  private completedAt?: number;
  private kind: RequestKind = 'none';
  private lineBuf = '';
  private newChatRespBuf = '';
  private newChatBatchIdx = 0;
  private sessionId = '';
  private assistantMessageId = '';
  private assistantFrameId = '';
  private requestModel?: string;
  private responseModel?: string;
  private promptText = '';
  private failedOrCanceled = false;
  private fallbackText = '';
  private chunksByMessage = new Map<string, ContentChunk[]>();

  constructor(private readonly reqId: string) {}

  onRequest(url: string, method: string, body: string | null): void {
    if (method.toUpperCase() !== 'POST') return;
    const pathname = safePathname(url);
    if (!pathname) return;

    const batchIdx = newChatBatchIndex(pathname);
    if (batchIdx >= 0) {
      this.kind = 'new_chat';
      this.newChatBatchIdx = batchIdx;
      this.parseNewChatRequest(body);
      return;
    }

    if (CHAT_PATH.test(pathname)) {
      this.kind = 'chat';
      this.parseChatRequest(body);
    }
  }

  onChunk(chunk: string): void {
    if (this.kind === 'new_chat') {
      if (this.newChatRespBuf.length < MAX_NEW_CHAT_RESP_BYTES) this.newChatRespBuf += chunk;
      return;
    }
    if (this.kind !== 'chat') return;

    this.lineBuf += chunk;
    let nl: number;
    while ((nl = this.lineBuf.indexOf('\n')) !== -1) {
      const line = this.lineBuf.slice(0, nl);
      this.lineBuf = this.lineBuf.slice(nl + 1);
      this.handleLine(line);
    }
  }

  onDone(): void {
    if (this.kind === 'new_chat') {
      this.finishNewChatResponse();
      return;
    }
    if (this.kind !== 'chat') return;
    if (this.lineBuf.length > 0) {
      this.handleLine(this.lineBuf);
      this.lineBuf = '';
    }
  }

  getTurn(): ChatTurn | null {
    if (this.kind !== 'chat') return null;

    const responseText = this.buildResponseText();
    const toolCalls = this.buildToolCalls();
    if (!this.promptText && !responseText && toolCalls.length === 0) return null;

    const sessionId = this.sessionId || this.reqId;
    const inputMessages: Msg[] = this.promptText ? [{ role: 'user', text: this.promptText }] : [];
    const outputMessages: Msg[] = responseText ? [{ role: 'assistant', text: responseText }] : [];

    return {
      site: 'mistral_web',
      sessionId,
      turnId: turnId(sessionId, this.assistantMessageId || this.reqId),
      requestModel: this.requestModel,
      responseModel: this.responseModel,
      promptText: this.promptText,
      inputMessages,
      outputMessages,
      responseText,
      toolCalls,
      startedAt: this.startedAt,
      completedAt: this.failedOrCanceled ? undefined : this.completedAt,
      captureMode: 'sse',
    };
  }

  private parseNewChatRequest(body: string | null): void {
    const parsed = safeJson(body);
    if (!isRecord(parsed)) return;
    const key = String(this.newChatBatchIdx);
    const batchEntry = isRecord(parsed[key])
      ? parsed[key]
      : this.newChatBatchIdx === 0 && isRecord(parsed['0'])
        ? parsed['0']
        : parsed;
    const json = isRecord(batchEntry.json) ? batchEntry.json : batchEntry;
    const prompt = extractTextValue(json.content ?? json.messageInput ?? json.prompt);
    if (prompt) this.promptText = prompt;
    if (typeof json.model === 'string' && json.model) this.requestModel = json.model;
  }

  private finishNewChatResponse(): void {
    if (!this.promptText) return;
    const parsed = safeJson(this.newChatRespBuf);
    let chatId = '';
    if (parsed !== undefined) {
      const envelope = Array.isArray(parsed) ? parsed[this.newChatBatchIdx] : parsed;
      if (isRecord(envelope)) {
        const result = isRecord(envelope.result) ? envelope.result : undefined;
        const data = result && isRecord(result.data) ? result.data : undefined;
        const json = data && isRecord(data.json) ? data.json : undefined;
        if (json && typeof json.chatId === 'string') chatId = json.chatId;
      }
    } else if (this.newChatBatchIdx === 0) {
      // Fallback when a very large message.newChat response was truncated past MAX_NEW_CHAT_RESP_BYTES.
      const m = /"chatId"\s*:\s*"([^"]+)"/.exec(this.newChatRespBuf);
      if (m) chatId = m[1];
    }
    if (chatId) {
      rememberPrompt(chatId, { promptText: this.promptText, model: this.requestModel });
    }
  }

  private parseChatRequest(body: string | null): void {
    const parsed = safeJson(body);
    if (!isRecord(parsed)) return;

    if (typeof parsed.chatId === 'string' && parsed.chatId) {
      this.sessionId = parsed.chatId;
    } else if (typeof parsed.chat_id === 'string' && parsed.chat_id) {
      this.sessionId = parsed.chat_id;
    }
    if (typeof parsed.model === 'string' && parsed.model) {
      this.requestModel = parsed.model;
    }

    const directPrompt = extractTextValue(
      parsed.messageInput ?? parsed.content ?? parsed.prompt ?? lastUserMessage(parsed.messages),
    );
    if (directPrompt) {
      this.promptText = directPrompt;
    } else if (this.sessionId) {
      const pending = claimPrompt(this.sessionId);
      if (pending) {
        this.promptText = pending.promptText;
        if (!this.requestModel && pending.model) this.requestModel = pending.model;
      }
    }
  }

  private handleLine(rawLine: string): void {
    const trimmed = rawLine.trim();
    if (!trimmed) return;

    // Tolerate SSE framing if Mistral ever wraps frames as `data: ...`.
    if (trimmed.startsWith('data:')) {
      const payload = trimmed.slice(5).trim();
      if (payload === '[DONE]') {
        if (!this.failedOrCanceled) this.completedAt = Date.now();
        return;
      }
      this.handleJsonPayload(safeJson(payload));
      return;
    }

    // Raw JSON line without channel prefix.
    if (trimmed.startsWith('{')) {
      this.handleJsonPayload(safeJson(trimmed));
      return;
    }

    // Channel-prefixed line: `<channel>:<json>` (e.g. `15:{"json":...}`, `0:"delta"`, `3:"error"`, `d:{...}`).
    const sep = trimmed.indexOf(':');
    if (sep <= 0) return;
    const channel = trimmed.slice(0, sep);
    const payload = safeJson(trimmed.slice(sep + 1));
    if (payload === undefined) return;

    // Vercel AI SDK text channel (`0:"..."`), error string channel (`3:"..."`), finish channel (`d:{...}`).
    // Numeric prefixes carrying JSON object payloads (e.g. `3:{"json":{"type":"message",...}}`) are
    // Le Chat stream reference ids and must be parsed by handleJsonPayload rather than treated as errors.
    if (channel === '0' && typeof payload === 'string') {
      this.fallbackText += payload;
      return;
    }
    if (channel === '3' && typeof payload === 'string') {
      this.failedOrCanceled = true;
      return;
    }
    if ((channel === 'd' || channel === 'e') && isRecord(payload)) {
      const reason = typeof payload.finishReason === 'string' ? payload.finishReason : '';
      if (reason === 'error' || reason === 'cancelled' || reason === 'canceled') {
        this.failedOrCanceled = true;
      } else if (reason && !this.failedOrCanceled) {
        this.completedAt = Date.now();
      }
      return;
    }

    this.handleJsonPayload(payload);
  }

  private handleJsonPayload(payload: unknown): void {
    if (!isRecord(payload)) return;
    const inner = isRecord(payload.json) ? payload.json : payload;

    if (inner.type === 'error' || payload.error != null || inner.error != null) {
      this.failedOrCanceled = true;
      return;
    }

    if (inner.type === 'done' || inner.type === 'stream_end' || inner.type === 'complete') {
      if (!this.failedOrCanceled) this.completedAt = Date.now();
      return;
    }

    if (typeof inner.chatId === 'string' && inner.chatId && !this.sessionId) {
      this.sessionId = inner.chatId;
    }
    if (typeof inner.model === 'string' && inner.model) {
      this.responseModel = inner.model;
    }

    const messageId = typeof inner.messageId === 'string' ? inner.messageId : '';
    const patches = Array.isArray(inner.patches) ? inner.patches : undefined;
    if (!messageId || !patches) return;

    for (const rawPatch of patches) {
      if (!isRecord(rawPatch) || typeof rawPatch.path !== 'string') continue;
      this.applyPatch(messageId, String(rawPatch.op ?? ''), rawPatch.path, rawPatch.value);
    }
  }

  private applyPatch(messageId: string, op: string, patchPath: string, value: unknown): void {
    if (patchPath === '/' && (op === 'replace' || op === 'add') && isRecord(value)) {
      if (value.role === 'assistant') {
        this.assistantFrameId = messageId;
        this.assistantMessageId = typeof value.id === 'string' && value.id ? value.id : messageId;
        if (typeof value.model === 'string' && value.model) this.responseModel = value.model;
        if (typeof value.chatId === 'string' && value.chatId && !this.sessionId) {
          this.sessionId = value.chatId;
        }
        if (Array.isArray(value.contentChunks)) {
          this.chunksByMessage.set(messageId, normalizeChunks(value.contentChunks));
        }
      }
      return;
    }

    if (patchPath === '/model' && (op === 'replace' || op === 'add') && typeof value === 'string' && value) {
      this.responseModel = value;
      return;
    }

    if (patchPath === '/generationStatus' && (op === 'replace' || op === 'add') && typeof value === 'string') {
      if (value === 'success') {
        if (!this.failedOrCanceled) this.completedAt = Date.now();
      } else if (value === 'failed' || value === 'canceled' || value === 'cancelled') {
        this.failedOrCanceled = true;
      }
      return;
    }

    if (patchPath === '/contentChunks' && (op === 'replace' || op === 'add') && Array.isArray(value)) {
      this.chunksByMessage.set(messageId, normalizeChunks(value));
      return;
    }

    if (patchPath === '/contentChunks/-' && op === 'add') {
      const list = this.ensureChunks(messageId);
      if (list.length < MAX_CHUNKS) list.push(normalizeChunk(value));
      return;
    }

    const idxMatch = CHUNK_INDEX_PATH.exec(patchPath);
    if (idxMatch) {
      const idx = Number(idxMatch[1]);
      if (idx < 0 || idx >= MAX_CHUNKS) return;
      const list = this.ensureChunks(messageId);
      if (op === 'add' || op === 'replace') {
        list[idx] = normalizeChunk(value);
      }
      return;
    }

    const textMatch = CHUNK_TEXT_PATH.exec(patchPath);
    if (textMatch && typeof value === 'string') {
      const idx = Number(textMatch[1]);
      if (idx < 0 || idx >= MAX_CHUNKS) return;
      const list = this.ensureChunks(messageId);
      const existing = list[idx] ?? { type: 'text', text: '' };
      if (op === 'append') {
        existing.text += value;
      } else if (op === 'replace' || op === 'add') {
        existing.text = value;
      }
      list[idx] = existing;
    }
  }

  private ensureChunks(messageId: string): ContentChunk[] {
    let list = this.chunksByMessage.get(messageId);
    if (!list) {
      list = [];
      this.chunksByMessage.set(messageId, list);
    }
    return list;
  }

  private activeChunks(): ContentChunk[] {
    if (this.assistantFrameId) {
      return this.chunksByMessage.get(this.assistantFrameId) ?? [];
    }
    if (this.assistantMessageId) {
      return this.chunksByMessage.get(this.assistantMessageId) ?? [];
    }
    // Graceful fallback if the stream omitted the root role="assistant" replace patch.
    const first = this.chunksByMessage.values().next().value;
    return first ?? [];
  }

  private buildResponseText(): string {
    const chunks = this.activeChunks();
    const fromChunks = chunks
      .filter((c) => c && c.type === 'text' && typeof c.text === 'string')
      .map((c) => c.text)
      .join('');
    return fromChunks || this.fallbackText;
  }

  private buildToolCalls(): ToolCall[] {
    const out: ToolCall[] = [];
    for (const chunk of this.activeChunks()) {
      if (!chunk || (chunk.type !== 'tool_call' && chunk.type !== 'tool_use')) continue;
      if (!chunk.name) continue;
      out.push({
        id: chunk.id || `${this.assistantMessageId || this.reqId}:tool:${out.length}`,
        name: chunk.name,
        ...(chunk.arguments !== undefined ? { arguments: chunk.arguments } : {}),
        ...(chunk.result !== undefined ? { result: chunk.result } : {}),
      });
    }
    return out;
  }
}

function normalizeChunks(raw: unknown[]): ContentChunk[] {
  const out: ContentChunk[] = [];
  for (let i = 0; i < raw.length && i < MAX_CHUNKS; i++) {
    out.push(normalizeChunk(raw[i]));
  }
  return out;
}

function normalizeChunk(raw: unknown): ContentChunk {
  if (!isRecord(raw)) return { type: 'unknown', text: '' };
  const type = typeof raw.type === 'string' ? raw.type : 'unknown';
  const text = typeof raw.text === 'string' ? raw.text : '';
  const chunk: ContentChunk = { type, text };
  if (typeof raw.id === 'string') chunk.id = raw.id;
  if (typeof raw.name === 'string') chunk.name = raw.name;
  if (raw.arguments !== undefined) chunk.arguments = raw.arguments;
  if (raw.result !== undefined) chunk.result = raw.result;
  return chunk;
}

function extractTextValue(value: unknown): string {
  if (typeof value === 'string') return value;
  if (Array.isArray(value)) {
    return value
      .map((part) => {
        if (typeof part === 'string') return part;
        if (isRecord(part) && (part.type === 'text' || part.type === undefined) && typeof part.text === 'string') {
          return part.text;
        }
        return '';
      })
      .join('');
  }
  if (isRecord(value) && typeof value.text === 'string') return value.text;
  return '';
}

function lastUserMessage(messages: unknown): unknown {
  if (!Array.isArray(messages)) return undefined;
  for (let i = messages.length - 1; i >= 0; i--) {
    const msg = messages[i];
    if (isRecord(msg) && msg.role === 'user') return msg.content ?? msg.text;
  }
  return undefined;
}

function safePathname(url: string): string | null {
  try {
    return new URL(url, 'https://chat.mistral.ai').pathname;
  } catch {
    return null;
  }
}

function safeJson(raw: string | null): unknown {
  if (!raw) return undefined;
  try {
    return JSON.parse(raw);
  } catch {
    return undefined;
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value != null && typeof value === 'object' && !Array.isArray(value);
}

export const mistralAdapter: SiteAdapter = {
  name: 'mistral_web',
  matchesHost: (host) => host === 'chat.mistral.ai',
  matchesRequest: (url, method) => {
    if (method.toUpperCase() !== 'POST') return false;
    const pathname = safePathname(url);
    return pathname != null && (CHAT_PATH.test(pathname) || newChatBatchIndex(pathname) >= 0);
  },
  createParser: (reqId) => new MistralParser(reqId),
};

registerAdapter(mistralAdapter);
