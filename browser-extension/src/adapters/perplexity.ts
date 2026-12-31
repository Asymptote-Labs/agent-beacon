// Perplexity (www.perplexity.ai) adapter.
//
// Perplexity streams an answer as Server-Sent Events over `fetch` from
// POST /rest/sse/perplexity_ask. The request body is JSON:
//   {"query_str": "<the query>", "params": {"model_preference": "turbo", "mode": "copilot",
//    "search_focus": "internet", "sources": ["web"], "query_source": "home" | "followup",
//    "last_backend_uuid": <previous answer, on a follow-up>, "read_write_token": ..., ...}}
//
// Confirmed against live captures of a free account on 2026-12-09 (fixtures/perplexity):
//   event: message   data: {<thread metadata>, "blocks": [...], "status": "PENDING",
//                           "final_sse_message": false}
//   ...
//   event: message   data: {..., "status": "COMPLETED", "final_sse_message": true}
//   event: end_of_stream   data: {}
//
// Every message repeats the thread metadata: `context_uuid` names the thread and stays the
// same across follow-ups; `backend_uuid` names this answer (a follow-up sends it back as
// `last_backend_uuid`); `thread_url_slug` changes per answer and is not an identity;
// `display_model` is the model that answered and `user_selected_model` the one picked.
//
// Blocks are keyed by `intended_usage`. A block either carries a whole document
// (`workflow_block`, `web_result_block`, `sources_mode_block`, ...) or a `diff_block`
// {field, patches} of RFC 6902 JSON Patch operations against the document of the same usage
// (path "" replaces it whole). The answer is the `workflow_root` block's workflow:
//   steps[]  {tool_name: "search_web", items: [WORKFLOW_ITEM_QUERIES {queries_payload.queries},
//                                             WORKFLOW_ITEM_SOURCES {sources_payload.sources}]}
//            {items: [WORKFLOW_ITEM_TEXT {text_payload: {chunks: [...], text, is_streaming}}]}
// Patches add the text item with its first chunk, append the rest at /chunks/N, and at the
// end set `text` to the whole answer, which is authoritative when present.
//
// Earlier builds sent the answer as an `ask_text` block (mirrored as `ask_text_0_markdown`)
// with markdown_block {chunks, answer, progress}; that shape is still read when no workflow
// text arrives. Anything the parser does not know is skipped, never thrown: an unknown block,
// a patch whose path does not resolve, a frame that is not JSON.
//
// Perplexity reports no token usage. Plan goals and search steps are its search UI, not model
// reasoning, and are not recorded as reasoning. `read_write_token` is a capability for the
// thread; it, the cookies, `visitor_id`, `user_nextauth_id`, `client_coordinates`,
// `browser_history_summary` and attachment URLs are never read into the turn.

import type { ChatTurn, ToolCall } from '../shared/types.js';
import { registerAdapter, type SiteAdapter, type TurnParser } from './adapter.js';
import { SSEParser } from './sse.js';
import { turnId } from '../shared/ids.js';

type Json = null | boolean | number | string | Json[] | { [key: string]: Json };
type JsonObject = { [key: string]: Json };

interface Patch {
  op: string;
  path: string;
  value?: Json;
}

const ASK_PATH = /^\/rest\/sse\/perplexity_ask$/;

class PerplexityParser implements TurnParser {
  private sse = new SSEParser();
  private readonly startedAt = Date.now();
  private completedAt?: number;
  private promptText = '';
  private requestModel?: string;
  private responseModel?: string;
  private sessionId = '';
  private answerId = '';
  private frontendId = '';
  private spaceId?: string;
  private requestRaw: JsonObject = {};
  /** Each block's document by intended_usage, as the patches leave it. */
  private documents = new Map<string, Json>();

  constructor(private readonly reqId: string) {}

  onRequest(_url: string, _method: string, body: string | null): void {
    const request = parseObject(body);
    if (!request) return;
    if (typeof request.query_str === 'string') this.promptText = request.query_str;
    const params = asObject(request.params);
    if (!params) return;
    if (typeof params.model_preference === 'string') this.requestModel = params.model_preference;
    if (typeof params.frontend_uuid === 'string') this.frontendId = params.frontend_uuid;
    // A question asked inside a Space (collection) names it here. Its name is not in this request
    // or the stream, only in other routes the adapter does not read.
    if (typeof params.target_collection_uuid === 'string' && params.target_collection_uuid) {
      this.spaceId = params.target_collection_uuid;
    }
    // Only these settings are kept, never the rest of the body (see the header).
    for (const key of ['mode', 'search_focus', 'sources', 'query_source'] as const) {
      if (params[key] !== undefined) this.requestRaw[key] = params[key];
    }
  }

  onChunk(chunk: string): void {
    for (const event of this.sse.push(chunk)) this.onEvent(event.event, event.data);
  }

  onDone(): void {
    for (const event of this.sse.flush()) this.onEvent(event.event, event.data);
  }

  private onEvent(name: string, data: string): void {
    if (name === 'end_of_stream') {
      this.completedAt ??= Date.now();
      return;
    }
    if (name !== 'message') return; // `error` and unknown events leave the turn partial
    const message = parseObject(data);
    if (!message) return;
    if (typeof message.context_uuid === 'string' && message.context_uuid) this.sessionId = message.context_uuid;
    if (typeof message.backend_uuid === 'string' && message.backend_uuid) this.answerId = message.backend_uuid;
    if (typeof message.display_model === 'string' && message.display_model) this.responseModel = message.display_model;
    if (Array.isArray(message.blocks)) {
      for (const block of message.blocks) this.applyBlock(asObject(block));
    }
    if (message.final_sse_message === true) this.completedAt ??= Date.now();
  }

  private applyBlock(block: JsonObject | undefined): void {
    const usage = block?.intended_usage;
    if (!block || typeof usage !== 'string') return;
    const diff = asObject(block.diff_block);
    if (diff) {
      let document: Json = this.documents.get(usage) ?? {};
      for (const patch of Array.isArray(diff.patches) ? diff.patches : []) {
        const op = asPatch(patch);
        if (op) document = applyPatch(document, op);
      }
      this.documents.set(usage, document);
      return;
    }
    for (const [key, value] of Object.entries(block)) {
      if (key.endsWith('_block') && value !== null && typeof value === 'object') {
        this.documents.set(usage, structuredClone(value));
        return;
      }
    }
  }

  getTurn(): ChatTurn | null {
    const responseText = this.answerText();
    if (!responseText && !this.promptText) return null;
    // The thread id arrives with the first message; a stream cut before it gets a clearly
    // synthetic per-request id, never the answer id.
    const sessionId = this.sessionId || `perplexity-unknown-${this.reqId}`;
    const turnKey = this.answerId || this.frontendId || `r${this.reqId}`;
    const search = this.searchCall(turnKey);
    return {
      site: 'perplexity_web',
      sessionId,
      turnId: turnId(sessionId, turnKey),
      requestModel: this.requestModel,
      responseModel: this.responseModel,
      promptText: this.promptText,
      inputMessages: this.promptText ? [{ role: 'user', text: this.promptText }] : [],
      outputMessages: responseText ? [{ role: 'assistant', text: responseText }] : [],
      responseText,
      toolCalls: search ? [search] : [],
      spaceId: this.spaceId,
      startedAt: this.startedAt,
      completedAt: this.completedAt,
      captureMode: 'sse',
      raw: Object.keys(this.requestRaw).length ? { request: this.requestRaw } : undefined,
    };
  }

  /** The answer: the workflow's text items, else the legacy ask_text block. */
  private answerText(): string {
    const texts: string[] = [];
    for (const item of this.workflowItems('WORKFLOW_ITEM_TEXT')) {
      const payload = asObject(asObject(item.payload)?.text_payload);
      const text = payload ? textOf(payload.text, payload.chunks) : '';
      if (text) texts.push(text);
    }
    if (texts.length) return texts.join('\n\n');
    // ask_text before its mirror, so a mirrored answer is read once.
    for (const usage of ['ask_text', 'ask_text_0_markdown']) {
      const markdown = asObject(asObject(this.documents.get(usage))?.markdown_block ?? this.documents.get(usage));
      const text = markdown ? textOf(markdown.answer, markdown.chunks) : '';
      if (text) return text;
    }
    return '';
  }

  /** One web_search call per turn: the queries Perplexity ran and the sources it read. */
  private searchCall(turnKey: string): ToolCall | undefined {
    const queries: string[] = [];
    const sources: { name: string; url: string }[] = [];
    const seen = new Set<string>();
    const addSource = (value: Json) => {
      const source = asObject(value);
      const url = source?.url;
      if (typeof url !== 'string' || !url || seen.has(url)) return;
      seen.add(url);
      sources.push({ name: typeof source?.name === 'string' ? source.name : '', url });
    };
    for (const step of this.workflowSteps()) {
      if (step.tool_name !== 'search_web') continue;
      for (const item of asArray(step.items)) {
        const payload = asObject(asObject(item)?.payload);
        for (const query of asArray(asObject(payload?.queries_payload)?.queries)) {
          if (typeof query === 'string' && query && !queries.includes(query)) queries.push(query);
        }
        asArray(asObject(payload?.sources_payload)?.sources).forEach(addSource);
      }
    }
    asArray(asObject(this.documents.get('web_results'))?.web_results).forEach(addSource);
    if (!queries.length && !sources.length) return undefined;
    return {
      id: `${turnKey}:search`,
      name: 'web_search',
      arguments: { queries },
      result: { results: sources },
    };
  }

  private workflowSteps(): JsonObject[] {
    const workflow = asObject(this.documents.get('workflow_root'));
    return asArray(workflow?.steps).flatMap((step): JsonObject[] => {
      const object = asObject(step);
      return object ? [object] : [];
    });
  }

  private workflowItems(type: string): JsonObject[] {
    return this.workflowSteps().flatMap((step) =>
      asArray(step.items).flatMap((item): JsonObject[] => {
        const object = asObject(item);
        return object?.type === type ? [object] : [];
      }),
    );
  }
}

/** A text payload's whole text: `text` when set, else its chunks joined. */
function textOf(text: Json | undefined, chunks: Json | undefined): string {
  if (typeof text === 'string' && text) return text;
  return asArray(chunks)
    .filter((chunk): chunk is string => typeof chunk === 'string')
    .join('');
}

const UNSAFE_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

/**
 * Applies one RFC 6902 operation (add, replace, remove; the others are not sent) to a copy-free
 * document and returns the document, which is new only when the path is "". A path that does
 * not resolve leaves the document as it was.
 */
export function applyPatch(document: Json, patch: Patch): Json {
  if (patch.path === '') return patch.op === 'remove' ? {} : structuredClone(patch.value ?? null);
  const keys = patch.path
    .split('/')
    .slice(1)
    .map((key) => key.replace(/~1/g, '/').replace(/~0/g, '~'));
  // A path through a prototype key would write onto a shared prototype, not the document.
  if (keys.some((key) => UNSAFE_KEYS.has(key))) return document;
  let target: Json | undefined = document;
  for (const key of keys.slice(0, -1)) {
    if (Array.isArray(target)) target = target[Number(key)];
    else {
      const object = asObject(target);
      target = object && Object.hasOwn(object, key) ? object[key] : undefined;
    }
    if (target === undefined) return document;
  }
  const last = keys[keys.length - 1];
  const value = structuredClone(patch.value ?? null);
  if (Array.isArray(target)) {
    const index = last === '-' ? target.length : Number(last);
    if (!Number.isInteger(index) || index < 0 || index > target.length) return document;
    if (patch.op === 'add') target.splice(index, 0, value);
    else if (patch.op === 'replace' && index < target.length) target[index] = value;
    else if (patch.op === 'remove' && index < target.length) target.splice(index, 1);
    return document;
  }
  const object = asObject(target);
  if (!object) return document;
  if (patch.op === 'add' || patch.op === 'replace') object[last] = value;
  else if (patch.op === 'remove') delete object[last];
  return document;
}

function asPatch(value: Json): Patch | undefined {
  const object = asObject(value);
  if (!object || typeof object.op !== 'string' || typeof object.path !== 'string') return undefined;
  return { op: object.op, path: object.path, value: object.value };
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
  return value !== null && value !== undefined && typeof value === 'object' && !Array.isArray(value) ? value : undefined;
}

function asArray(value: Json | undefined): Json[] {
  return Array.isArray(value) ? value : [];
}

export const perplexityAdapter: SiteAdapter = {
  name: 'perplexity_web',
  // The app is served from www only; the apex redirects there and never runs a page.
  matchesHost: (host) => host === 'www.perplexity.ai',
  // The ask stream only. /rest/sse/perplexity_ask/reconnect/<id> (an answer resumed after a
  // reload) is not read until a capture shows its shape.
  matchesRequest: (url, method) => {
    if (method.toUpperCase() !== 'POST') return false;
    try {
      return ASK_PATH.test(new URL(url, 'https://www.perplexity.ai').pathname);
    } catch {
      return false;
    }
  },
  createParser: (reqId) => new PerplexityParser(reqId),
};

registerAdapter(perplexityAdapter);
