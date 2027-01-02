// DeepSeek (chat.deepseek.com) adapter.
//
// DeepSeek streams an answer as Server-Sent Events over `fetch` from
// POST /api/v0/chat/completion. The request body is JSON:
//   {"chat_session_id": "<uuid>", "parent_message_id": null | <id>, "prompt": "<text>",
//    "ref_file_ids": [], "thinking_enabled": false, "search_enabled": false}
//
// The response stream carries lifecycle events (`ready`, `update_session`, `title`,
// `close`) and unnamed JSON patch events against a `response` object:
//   event: ready     data: {"request_message_id": 1, "response_message_id": 2}
//   data: {"v": {"response": {"message_id": 2, "model": "", "fragments": [], "status": "WIP"}}}
//   data: {"p": "response/fragments", "o": "APPEND", "v": [{"id": 1, "type": "THINK", "content": "..."}]}
//   data: {"p": "response/fragments/-1/content", "o": "APPEND", "v": "..."}
//   data: {"v": "..."}                                      // shorthand continuation on the active path
//   data: {"p": "response/fragments", "o": "APPEND", "v": [{"id": 2, "type": "RESPONSE", "content": "..."}]}
//   data: {"p": "response", "o": "BATCH", "v": [{"p": "status", "v": "FINISHED"}]}
//   event: close     data: {}
//
// Earlier builds also patched flat `response/content` and `response/thinking_content` paths;
// both shapes are read. Only `RESPONSE` fragments (or `response/content`) are accumulated as
// the answer text; `THINK` / `thinking_content` reasoning and `SEARCH` result fragments are
// kept out of the answer text.
//
// The current fixtures are synthetic (fixtures/deepseek/README.md): they follow the documented
// wire shapes but were not recorded from a live account. The parser is defensive: an unknown
// event, malformed JSON, or unrecognized patch path is skipped, never thrown.
//
// DeepSeek web streams do not expose a split input/output token usage object, so usage is left
// unset. Proof-of-work headers (`x-ds-pow-response`), bearer tokens, cookies, and any fields
// outside prompt and safe boolean flags are never read or forwarded.

import type { ChatTurn } from '../shared/types.js';
import { registerAdapter, type SiteAdapter, type TurnParser } from './adapter.js';
import { SSEParser } from './sse.js';
import { turnId } from '../shared/ids.js';

type Json = null | boolean | number | string | Json[] | { [key: string]: Json };
type JsonObject = { [key: string]: Json };

interface Fragment {
  type: string;
  content: string;
}

const COMPLETION_PATH = /^\/api\/v0\/chat\/(completion|edit_message|regenerate|continue|resume_stream)$/;
// `continue` and `resume_stream` extend an answer that already exists and may repeat its
// `response_message_id`; they carry only the text streamed after the request.
const CONTINUATION_PATH = /^\/api\/v0\/chat\/(continue|resume_stream)$/;
const FRAGMENT_CONTENT_PATH = /^response\/fragments\/(-1|\d+)\/content$/;
const UNSAFE_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

class DeepSeekParser implements TurnParser {
  private sse = new SSEParser();
  private readonly startedAt = Date.now();
  private completedAt?: number;
  private promptText = '';
  private sessionId = '';
  private messageId = '';
  private requestModel?: string;
  private responseModel?: string;
  private requestRaw: JsonObject = {};
  private fragments: Fragment[] = [];
  private flatAnswer = '';
  private activePath = '';
  private activeOp = 'APPEND';
  private continuation = false;

  constructor(private readonly reqId: string) {}

  onRequest(url: string, _method: string, body: string | null): void {
    this.continuation = isContinuation(url);
    const request = parseObject(body);
    if (!request) return;
    if (typeof request.prompt === 'string') this.promptText = request.prompt;
    if (typeof request.chat_session_id === 'string' && request.chat_session_id) {
      this.sessionId = request.chat_session_id;
    }
    if (typeof request.model === 'string' && request.model) {
      this.requestModel = request.model;
    }
    // Keep only safe mode flags; never copy tokens, credentials, or raw bodies.
    for (const key of ['thinking_enabled', 'search_enabled'] as const) {
      if (typeof request[key] === 'boolean') this.requestRaw[key] = request[key];
    }
  }

  onChunk(chunk: string): void {
    for (const event of this.sse.push(chunk)) this.onEvent(event.event, event.data);
  }

  onDone(): void {
    for (const event of this.sse.flush()) this.onEvent(event.event, event.data);
  }

  private onEvent(name: string, data: string): void {
    if (name === 'close' || name === 'finish') {
      this.completedAt ??= Date.now();
      return;
    }
    if (name === 'error' || name === 'update_session' || name === 'title') {
      return;
    }
    const obj = parseObject(data);
    if (!obj) return;

    if (name === 'ready') {
      const id = asId(obj.response_message_id);
      if (id) this.messageId = id;
      if (typeof obj.chat_session_id === 'string' && obj.chat_session_id && !this.sessionId) {
        this.sessionId = obj.chat_session_id;
      }
      return;
    }

    if (name !== 'message') return;

    // Error envelopes (`{code, msg}` / `{error}`) carry no patch value and leave the turn partial.
    if (obj.v === undefined) return;

    // Initial response snapshot: `{"v": {"response": {...}}}` with no `p`.
    if (obj.p === undefined) {
      const vObj = asObject(obj.v);
      const response = vObj ? asObject(vObj.response) : undefined;
      if (response) {
        this.applySnapshot(response);
        return;
      }
    }

    const rawPath = typeof obj.p === 'string' ? normalizePath(obj.p) : undefined;
    const rawOp = typeof obj.o === 'string' ? obj.o.toUpperCase() : undefined;
    this.applyPatch(rawPath, rawOp, obj.v);
  }

  private applySnapshot(response: JsonObject): void {
    const id = asId(response.message_id);
    if (id) this.messageId = id;
    if (typeof response.model === 'string' && response.model) this.responseModel = response.model;
    if (response.status === 'FINISHED') this.completedAt ??= Date.now();
    if (typeof response.content === 'string' && response.content) {
      this.flatAnswer += response.content;
      this.activePath = 'response/content';
      this.activeOp = 'APPEND';
    }
    if (Array.isArray(response.fragments)) {
      for (const item of response.fragments) this.pushFragment(item);
      if (this.fragments.length > 0) {
        this.activePath = 'response/fragments/-1/content';
        this.activeOp = 'APPEND';
      }
    }
  }

  private applyPatch(path: string | undefined, op: string | undefined, value: Json): void {
    let targetPath: string;
    let effectiveOp: string;
    if (path !== undefined) {
      targetPath = path;
      effectiveOp = op ?? (targetPath === 'response/content' || FRAGMENT_CONTENT_PATH.test(targetPath) ? 'APPEND' : 'SET');
      this.activePath = targetPath;
      this.activeOp = effectiveOp;
    } else {
      if (!this.activePath) return;
      targetPath = this.activePath;
      effectiveOp = op ?? this.activeOp;
    }

    if (hasUnsafeSegment(targetPath)) return;

    if (effectiveOp === 'BATCH' && Array.isArray(value)) {
      for (const item of value) {
        const sub = asObject(item);
        if (!sub || sub.v === undefined) continue;
        const subPath = typeof sub.p === 'string' ? normalizePath(sub.p) : '';
        const fullPath = subPath ? (targetPath ? `${targetPath}/${subPath}` : subPath) : targetPath;
        const subOp = typeof sub.o === 'string' ? sub.o.toUpperCase() : undefined;
        this.applyPatch(fullPath, subOp, sub.v);
      }
      return;
    }

    if (targetPath === 'response/fragments') {
      if (effectiveOp === 'SET' && Array.isArray(value)) {
        this.fragments = [];
        for (const item of value) this.pushFragment(item);
      } else if (effectiveOp === 'APPEND') {
        const items = Array.isArray(value) ? value : [value];
        for (const item of items) this.pushFragment(item);
      }
      if (this.fragments.length > 0) {
        this.activePath = 'response/fragments/-1/content';
        this.activeOp = 'APPEND';
      }
      return;
    }

    const fragMatch = FRAGMENT_CONTENT_PATH.exec(targetPath);
    if (fragMatch) {
      if (typeof value !== 'string') return;
      const idx = fragMatch[1] === '-1' ? this.fragments.length - 1 : Number(fragMatch[1]);
      const frag = idx >= 0 && idx < this.fragments.length ? this.fragments[idx] : undefined;
      if (!frag) return;
      if (effectiveOp === 'APPEND') frag.content += value;
      else if (effectiveOp === 'SET') frag.content = value;
      return;
    }

    if (targetPath === 'response/content') {
      if (typeof value !== 'string') return;
      if (effectiveOp === 'APPEND') this.flatAnswer += value;
      else if (effectiveOp === 'SET') this.flatAnswer = value;
      return;
    }

    if (targetPath === 'response/status') {
      if (value === 'FINISHED') this.completedAt ??= Date.now();
      return;
    }

    if (targetPath === 'response/model') {
      if (typeof value === 'string' && value) this.responseModel = value;
      return;
    }

    if (targetPath === 'response/message_id') {
      const id = asId(value);
      if (id) this.messageId = id;
    }
  }

  private pushFragment(item: Json): void {
    const obj = asObject(item);
    if (!obj) return;
    const type = typeof obj.type === 'string' ? obj.type.toUpperCase() : '';
    const content = typeof obj.content === 'string' ? obj.content : '';
    this.fragments.push({ type, content });
  }

  getTurn(): ChatTurn | null {
    const responseText = this.answerText();
    if (!responseText && !this.promptText) return null;
    const sessionId = this.sessionId || `deepseek-unknown-${this.reqId}`;
    // A continuation is recorded as its own turn, so it never shares a turn id (and record id)
    // with the original answer whose message id it may repeat.
    const turnKey = this.continuation
      ? `${this.messageId || 'r'}c${this.reqId}`
      : this.messageId || `r${this.reqId}`;
    return {
      site: 'deepseek_web',
      sessionId,
      turnId: turnId(sessionId, turnKey),
      requestModel: this.requestModel,
      responseModel: this.responseModel,
      promptText: this.promptText,
      inputMessages: this.promptText ? [{ role: 'user', text: this.promptText }] : [],
      outputMessages: responseText ? [{ role: 'assistant', text: responseText }] : [],
      responseText,
      toolCalls: [],
      startedAt: this.startedAt,
      completedAt: this.completedAt,
      captureMode: 'sse',
      raw: Object.keys(this.requestRaw).length ? { request: this.requestRaw } : undefined,
    };
  }

  private answerText(): string {
    const parts = this.fragments
      .filter((f) => f.type === 'RESPONSE' && f.content.length > 0)
      .map((f) => f.content);
    if (parts.length > 0) return parts.join('\n\n');
    return this.flatAnswer;
  }
}

function isContinuation(url: string): boolean {
  try {
    return CONTINUATION_PATH.test(new URL(url, 'https://chat.deepseek.com').pathname);
  } catch {
    return false;
  }
}

function normalizePath(path: string): string {
  return path.replace(/^\/+/, '');
}

function hasUnsafeSegment(path: string): boolean {
  return path.split('/').some((seg) => UNSAFE_KEYS.has(seg));
}

function asId(value: Json | undefined): string | undefined {
  if (typeof value === 'number' && Number.isFinite(value)) return String(value);
  if (typeof value === 'string' && value) return value;
  return undefined;
}

function parseObject(text: string | null): JsonObject | undefined {
  if (!text) return undefined;
  try {
    return asObject(JSON.parse(text) as Json);
  } catch {
    return undefined;
  }
}

function asObject(value: Json | undefined): JsonObject | undefined {
  return value !== null && value !== undefined && typeof value === 'object' && !Array.isArray(value)
    ? value
    : undefined;
}

export const deepseekAdapter: SiteAdapter = {
  name: 'deepseek_web',
  matchesHost: (host) => host === 'chat.deepseek.com',
  matchesRequest: (url, method) => {
    if (method.toUpperCase() !== 'POST') return false;
    try {
      return COMPLETION_PATH.test(new URL(url, 'https://chat.deepseek.com').pathname);
    } catch {
      return false;
    }
  },
  createParser: (reqId) => new DeepSeekParser(reqId),
};

registerAdapter(deepseekAdapter);
