// ChatGPT (chatgpt.com / chat.openai.com) adapter.
//
// ChatGPT streams the assistant turn as Server-Sent Events over `fetch` from
// POST /backend-api/f/conversation, using OpenAI's `delta_encoding: v1` format:
//   event: delta_encoding   data: "v1"
//   data: {"type":"resume_conversation_token", "conversation_id":"..."}
//   event: delta  data: {"p":"","o":"add","v":{"message":{...}}}      ← seed a message
//   event: delta  data: {"v":{"message":{...}}}                        ← bare: inherits o/p (add @ "")
//   event: delta  data: {"p":"/message/content/parts/0","o":"append","v":"tok"}
//   event: delta  data: {"v":"more"}                                   ← bare: inherits append @ path
//   event: delta  data: {"o":"patch","p":"","v":[{op},{op},...]}       ← batched ops
//   data: {"type":"message_stream_complete", ...}
//   data: [DONE]
//
// A frame carrying only `v` inherits the previous frame's `o` (op) and `p`
// (path). Each root `add` creates a message, numbered from 0 in stream order;
// a frame's `c` names the message it applies to and is inherited the same way.
// Ops for different messages interleave, so applying every op to the newest
// message duplicates text.
//
// One turn adds many messages: system and context messages, the assistant's
// call to a tool (recipient `web.run`), the tool's replies (author.role 'tool',
// with metadata.search_model_queries and metadata.search_result_groups),
// reasoning (`thoughts`, `reasoning_recap`), and the visible answer. An answer
// interrupted by a tool call streams one text message per segment and, when
// there are several, also a merged message (metadata.is_merged_message) whose
// text is all of them joined.
//
// Handoff. ChatGPT sometimes stops streaming a turn inline and moves it to
// POST /backend-api/f/conversation/resume, whose body is
// {"conversation_id": "...", "offset": N} and whose response is the same
// delta_encoding v1 SSE. The send stream then carries a typed `stream_handoff`
// event. The send parser that sees it parks its prompt and stream state under
// the conversation id, and the resume parser for that conversation takes them
// over, so the turn is recorded once, by the resume stream. The assembler holds
// the closed send stream for HOLD_MS (`holdMs`); a send stream no resume claims
// in that time is recorded as it stands, prompt and partial answer, as an
// unfinished turn always was. A resume also claims a send stream the page
// cancelled mid-reply without a handoff event. With offset 0 the resume stream
// replays the turn from its start and its own messages are used; with a later
// offset it continues the parked messages. A resume with nothing parked replays a turn another tab may be
// streaming too (ChatGPT resumes a reply that is still being written when the chat
// is opened in a second tab): it is recorded from the resume stream alone only when
// no other stream in this browser is delivering that conversation's turn and none
// has recorded the same turn, such as a turn sent from another device.
//
// Background tabs. When a tab that was in the background while a reply was written
// comes back, ChatGPT fetches the conversation as JSON (GET /backend-api/conversations/{id})
// and then cancels the send stream it was reading; the finished answer is in the JSON, not
// the stream. A snapshot whose newest message (`current_node`) is a finished answer to this
// turn's user message (the stream echoes it, with the id the conversation stores; by
// creation time when the stream had not echoed it yet) completes that send stream's
// turn, so it is recorded once and complete, with every answer segment of the turn (a
// web search splits one). The JSON may
// arrive before or after the page cancels the stream: a cancelled send stream (or a
// handed-off one) is held for HOLD_MS like a handoff, and a snapshot in that time claims it
// and records the turn, prompt included. Any other fetch of a conversation, such as
// opening a chat, records nothing.

import type { Attachment, ChatTurn, Msg, ToolCall } from '../shared/types.js';
import { registerAdapter, type SiteAdapter, type TurnParser } from './adapter.js';
import { SSEParser, type SSEEvent } from './sse.js';
import { turnId } from '../shared/ids.js';

class ChatGptParser implements TurnParser {
  private sse = new SSEParser();
  private reqId: string;
  private sessionId = '';
  private requestModel?: string;
  private promptText = '';
  private inputMessages: Msg[] = [];
  private spaceId?: string;
  private agentId?: string;
  private agentName?: string;
  private attachments: Attachment[] = [];
  private startedAt = Date.now();
  private completedAt?: number;

  // delta_encoding v1 cursor + document state
  private lastOp = '';
  private lastPath = '';
  private lastC = -1;
  private nextC = 0;
  /** Every message the stream added, keyed by its `c` index. */
  private messages = new Map<number, any>();

  /** This parser reads a /conversation/resume stream. */
  private resume = false;
  /** This resume stream took over a held send stream (handed off or cancelled) in this browser. */
  private adopted = false;
  /** The send stream announced a handoff: its turn is the resume stream's to record. */
  private handedOff = false;
  /** Registered as the stream that records its conversation's current turn. */
  private owning = false;
  /** This parser reads a conversation fetched as JSON (GET .../conversations/{id}). */
  private snapshot = false;
  private snapshotBody = '';
  /** The finished answer messages a conversation snapshot supplied for this turn. */
  private snapshotAnswers?: any[];
  /** Every message of the turn from a conversation snapshot (for tool calls). */
  private snapshotTurnMessages?: any[];
  /** This snapshot parser records a held turn itself (its send stream already closed). */
  private recordsSnapshot = false;
  /** This parser reads a pre-prompt file upload metadata request (POST .../files). */
  private upload = false;
  private uploadReqMeta?: Omit<Attachment, 'id'>;
  private uploadBody = '';
  /** A closed send stream that waits for a resume or snapshot to take its turn over. */
  private held = false;
  /** Another parser took this one's turn over and records it. */
  private claimed = false;
  /** The turn's user message id, as the stream echoes it back (the id the conversation stores). */
  private userMessageId?: string;

  constructor(reqId: string) {
    this.reqId = reqId;
  }

  onRequest(url: string, _method: string, body: string | null): void {
    const snapshotOf = snapshotConversationId(url);
    if (snapshotOf) {
      this.snapshot = true;
      this.sessionId = snapshotOf;
      return;
    }
    if (isFileUploadUrl(url)) {
      this.onUploadRequest(body);
      return;
    }
    if (isResumeUrl(url)) {
      this.onResumeRequest(body);
      return;
    }
    if (!body) return;
    try {
      const parsed = JSON.parse(body);
      if (typeof parsed?.conversation_id === 'string') {
        this.sessionId = parsed.conversation_id;
        this.own();
      }
      if (typeof parsed?.model === 'string') this.requestModel = parsed.model;
      this.applyGizmo(parsed);
      const { text, messages } = extractPrompt(parsed);
      this.promptText = text;
      this.inputMessages = messages;
      this.attachments = extractAttachments(parsed);
    } catch {
      /* non-JSON body — prompt stays empty */
    }
  }

  /** Record metadata only from POST /backend-api/files; never store URLs or file bytes. */
  private onUploadRequest(body: string | null): void {
    this.upload = true;
    if (!body) return;
    try {
      const parsed = JSON.parse(body);
      const meta: Omit<Attachment, 'id'> = {};
      if (typeof parsed?.file_name === 'string' && parsed.file_name) meta.name = parsed.file_name;
      const mediaType = firstNonEmptyString(parsed?.mime_type, parsed?.mimeType, parsed?.file_type);
      if (mediaType) meta.mediaType = mediaType;
      const size = nonNegativeNumber(parsed?.file_size ?? parsed?.size);
      if (size !== undefined) meta.size = size;
      this.uploadReqMeta = meta;
    } catch {
      /* ignore non-JSON upload requests */
    }
  }

  private applyGizmo(source: any): void {
    if (!source || typeof source !== 'object') return;
    const id = firstNonEmptyString(source.gizmo_id, source.conversation_mode?.gizmo_id);
    if (!id) return;
    const gizmoType = typeof source.gizmo_type === 'string' ? source.gizmo_type : '';
    const isProject = gizmoType === 'snorlax' || id.startsWith('g-p-');
    if (isProject) {
      this.spaceId ??= id;
      return;
    }
    this.agentId ??= id;
    const name = firstNonEmptyString(source.gizmo?.display?.name, source.gizmo_name);
    if (name) this.agentName ??= name;
  }

  /** A resume request names the conversation and where in the turn's stream to resume. */
  private onResumeRequest(body: string | null): void {
    this.resume = true;
    let offset = 0;
    try {
      const parsed = JSON.parse(body ?? '');
      if (typeof parsed?.conversation_id === 'string') this.sessionId = parsed.conversation_id;
      if (typeof parsed?.offset === 'number' && parsed.offset > 0) offset = parsed.offset;
    } catch {
      /* no usable body — recorded from the resume stream alone */
    }
    // A handed-off send stream, or one the page cancelled mid-reply and now resumes.
    const parked = this.sessionId ? (takeHandoff(this.sessionId) ?? takeCutOff(this.sessionId)) : undefined;
    if (parked) this.adopt(parked, offset > 0);
  }

  /** Take over a held send stream's prompt, and its messages when resuming mid-turn or
   *  finishing from a snapshot. The held stream then records nothing. */
  private adopt(from: ChatGptParser, continueMessages: boolean): void {
    from.claimed = true;
    this.adopted = true;
    this.own();
    this.promptText = from.promptText;
    this.inputMessages = from.inputMessages;
    this.spaceId ??= from.spaceId;
    this.agentId ??= from.agentId;
    this.agentName ??= from.agentName;
    if (this.attachments.length === 0 && from.attachments.length > 0) this.attachments = from.attachments;
    this.requestModel = from.requestModel;
    this.startedAt = from.startedAt;
    this.userMessageId ??= from.userMessageId;
    if (!continueMessages) return;
    this.messages = from.messages;
    this.lastOp = from.lastOp;
    this.lastPath = from.lastPath;
    this.lastC = from.lastC;
    this.nextC = from.nextC;
  }

  /** A send stream, or a resume stream that took one over, records its conversation's turn.
   *  A conversation snapshot never streams, so it never owns one. */
  private own(): void {
    if (this.owning || this.snapshot || !this.sessionId || (this.resume && !this.adopted)) return;
    this.owning = true;
    addOwner(this.sessionId, this);
  }

  private disown(): void {
    if (!this.owning) return;
    this.owning = false;
    removeOwner(this.sessionId, this);
  }

  metadataOnly(): boolean {
    return this.upload;
  }

  onChunk(chunk: string): void {
    if (this.upload) {
      this.uploadBody += chunk;
      return;
    }
    if (this.snapshot) {
      this.snapshotBody += chunk;
      return;
    }
    for (const evt of this.sse.push(chunk)) this.handle(evt);
  }

  onDone(): void {
    if (this.upload) {
      this.recordUpload();
      return;
    }
    if (this.snapshot) {
      this.applySnapshot();
      return;
    }
    for (const evt of this.sse.flush()) this.handle(evt);
    this.disown();
    // A stream that closed without finishing (handed off, or cancelled by the page, as
    // ChatGPT does when a background tab returns) is held so a resume or a conversation
    // snapshot can take its turn over. Handed-off streams are parked already.
    if (this.sessionId && (this.handedOff || (this.completedAt === undefined && !this.resume))) {
      this.held = true;
      if (!this.handedOff) parkCutOff(this.sessionId, this);
    }
  }

  /** How long the assembler holds this closed stream before recording it (see TurnParser). */
  holdMs(): number {
    return this.held && !this.claimed ? HOLD_MS : 0;
  }

  private recordUpload(): void {
    let resp: any;
    try {
      resp = JSON.parse(this.uploadBody);
    } catch {
      return;
    }
    const id = firstNonEmptyString(resp?.file_id, resp?.id);
    if (!id) return;
    const attachment: Attachment = { id, ...this.uploadReqMeta };
    const mediaType = firstNonEmptyString(resp?.mime_type, resp?.mimeType);
    if (mediaType && !attachment.mediaType) attachment.mediaType = mediaType;
    const size = nonNegativeNumber(resp?.file_size ?? resp?.size);
    if (size !== undefined && attachment.size === undefined) attachment.size = size;
    rememberUpload(attachment);
  }

  /**
   * A conversation fetched as JSON. When its newest message is a finished answer to a turn
   * whose stream this browser is still reading, or whose stream was just cut off, it
   * completes that turn. Any other fetch (opening a chat, reading history) records nothing.
   */
  private applySnapshot(): void {
    let conv: any;
    try {
      conv = JSON.parse(this.snapshotBody);
    } catch {
      return;
    }
    const found = finishedTurnAnswer(conv);
    if (!found) return;
    const { newest, answers, turn: turnMessages, userId } = found;
    this.applyGizmo(conv);
    const createdMs = typeof newest.create_time === 'number' ? newest.create_time * 1000 : Infinity;
    // The answer must reply to this turn's user message. Only when the stream has not echoed
    // that message yet does creation time decide, which cannot tell a turn from the one before.
    const ownsThisTurn = (p: ChatGptParser) =>
      (p.completedAt === undefined || p.handedOff) &&
      (p.userMessageId && userId ? p.userMessageId === userId : createdMs >= p.startedAt - SNAPSHOT_SKEW_MS);

    const live = liveOwner(this.sessionId, this, ownsThisTurn);
    if (live) {
      live.applyGizmo(conv);
      live.finishFromSnapshot(answers, turnMessages);
      return;
    }
    // A held stream (cancelled by the page, or handed off with no resume yet): this
    // snapshot claims it and records the whole turn, prompt included.
    const key = String(answers[answers.length - 1]?.id ?? '');
    const isFresh = (p: ChatGptParser) => ownsThisTurn(p) && !recordedBy(turnId(this.sessionId, key));
    const cut = takeCutOff(this.sessionId, isFresh) ?? takeHandoff(this.sessionId, isFresh);
    if (cut) {
      this.adopt(cut, true);
      this.finishFromSnapshot(answers, turnMessages);
      this.recordsSnapshot = true;
    }
  }

  private finishFromSnapshot(answers: any[], turnMessages: any[]): void {
    this.snapshotAnswers = answers;
    this.snapshotTurnMessages = turnMessages;
    this.completedAt ??= Date.now();
  }

  private handle(evt: SSEEvent): void {
    const data = evt.data;
    if (!data) return;
    if (data === '[DONE]') {
      // A handed-off stream ends, but its turn goes on in the resume stream.
      if (!this.handedOff) this.completedAt ??= Date.now();
      return;
    }
    if (evt.event === 'delta_encoding') return; // just declares "v1"

    let obj: any;
    try {
      obj = JSON.parse(data);
    } catch {
      return;
    }
    if (obj == null || typeof obj !== 'object') return;

    // Typed control events carry a `type` and are not delta ops.
    if (typeof obj.type === 'string' && !('v' in obj && (('o' in obj) || ('p' in obj)))) {
      if (obj.type === 'stream_handoff') {
        if (typeof obj.conversation_id === 'string' && !this.sessionId) this.sessionId = obj.conversation_id;
        // A resume stream that hands off again parks for the next resume the same way.
        if (this.sessionId) {
          this.handedOff = true;
          this.disown();
          parkHandoff(this.sessionId, this);
        }
        return;
      }
      switch (obj.type) {
        case 'resume_conversation_token':
          if (!this.sessionId && typeof obj.conversation_id === 'string') {
            this.sessionId = obj.conversation_id;
            this.own();
          }
          break;
        case 'message_stream_complete':
          if (!this.handedOff) this.completedAt ??= Date.now();
          break;
        // input_message / message_marker / title_generation / *_metadata → ignore
      }
      return;
    }

    // Delta op: resolve op, path and target message with bare-value inheritance.
    if ('o' in obj) this.lastOp = obj.o;
    if ('p' in obj) this.lastPath = obj.p;
    if (typeof obj.c === 'number') this.lastC = obj.c;
    if (this.lastOp === 'add' && (this.lastPath === '' || this.lastPath === '/')) {
      const c = typeof obj.c === 'number' ? obj.c : this.nextC;
      if (obj.v != null && typeof obj.v === 'object') {
        this.messages.set(c, withTextParts(obj.v));
        const m = obj.v.message;
        if (m?.author?.role === 'user' && typeof m.id === 'string') this.userMessageId = m.id;
        if (m?.metadata) this.applyGizmo(m.metadata);
      }
      this.lastC = c;
      this.nextC = Math.max(this.nextC, c + 1);
      return;
    }
    const root = this.messages.get(this.lastC);
    if (root) apply(root, this.lastOp, this.lastPath, obj.v);
  }

  getTurn(): ChatTurn | null {
    // A file upload metadata request is never a chat turn of its own.
    if (this.upload) return null;
    // A resume stream or a conversation snapshot took this turn over and records it.
    if (this.claimed) return null;
    // Recorded as it stands: nothing may take it over any more.
    if (this.held) releaseHeld(this);
    // A conversation snapshot records a turn only when it finished a cut-off one.
    if (this.snapshot && !this.recordsSnapshot) return null;
    const messages = [...this.messages.entries()]
      .sort(([a], [b]) => a - b)
      .map(([, root]) => root?.message)
      .filter((m) => m != null && typeof m === 'object');
    const answer = this.snapshotAnswers ?? answerMessages(messages);
    const responseText = answer.map(textOf).join('');
    if (!responseText && !this.promptText && this.attachments.length === 0) return null;

    const m = answer[answer.length - 1];
    const responseModel = m?.metadata?.model_slug ?? this.requestModel;
    const messageId: string = typeof m?.id === 'string' ? m.id : '';
    const sessionId = this.sessionId || `chatgpt-unknown-${this.reqId}`;
    const turnKey = messageId || `r${this.reqId}`;
    const id = turnId(sessionId, turnKey);

    // A resume stream with nothing to take over replays a turn this browser may
    // already be streaming, such as the same chat open in a second tab. It records
    // the turn only when no other stream is delivering it and none has recorded it.
    if (this.resume && !this.adopted) {
      if (hasOtherOwner(sessionId, this)) return null;
      const by = recordedBy(id);
      if (by && by !== this) return null;
    }
    if (this.completedAt !== undefined) markRecorded(id, this);

    return {
      site: 'chatgpt_web',
      sessionId,
      turnId: id,
      requestModel: this.requestModel,
      responseModel,
      promptText: this.promptText,
      inputMessages: this.inputMessages,
      outputMessages: [{ role: 'assistant', text: responseText }],
      responseText,
      toolCalls: extractToolCalls(this.snapshotTurnMessages ?? messages, m, messageId),
      usage: {}, // ChatGPT web does not stream token usage
      startedAt: this.startedAt,
      completedAt: this.completedAt,
      captureMode: 'sse',
      spaceId: this.spaceId,
      agentId: this.agentId,
      agentName: this.agentName,
      attachments: this.attachments.length > 0 ? this.attachments : undefined,
    };
  }
}

function apply(root: any, op: string, path: string, v: any): void {
  switch (op) {
    case 'add':
    case 'replace':
      setAt(root, path, v);
      break;
    case 'append':
      appendAt(root, path, v);
      break;
    case 'remove':
      removeAt(root, path);
      break;
    case 'patch':
      if (Array.isArray(v)) for (const s of v) apply(root, s?.o, s?.p ?? '', s?.v);
      break;
  }
}

/** Give an assistant text message with no parts an empty one, so the appends
 *  to /message/content/parts/0 that follow have somewhere to land. */
function withTextParts(root: any): any {
  const m = root.message;
  if (m && typeof m === 'object' && m.author?.role === 'assistant' && !Array.isArray(m.content?.parts)) {
    const type = m.content?.content_type ?? 'text';
    if (type === 'text') m.content = { ...m.content, content_type: 'text', parts: [''] };
  }
  return root;
}

/** The messages whose text is the visible answer: the merged message when
 *  the stream has one, otherwise every answer segment in order. */
function answerMessages(messages: any[]): any[] {
  const visible = messages.filter(isAnswerText);
  const merged = visible.filter((m) => m.metadata?.is_merged_message === true);
  return merged.length > 0 ? [merged[merged.length - 1]] : visible;
}

function isAnswerText(m: any): boolean {
  if (m.author?.role !== 'assistant') return false;
  if (m.recipient != null && m.recipient !== 'all') return false; // a call to a tool
  const type = m.content?.content_type;
  if (type !== 'text' && type !== 'multimodal_text') return false; // thoughts, context
  return m.channel == null || m.channel === 'final';
}

function textOf(m: any): string {
  const parts = m?.content?.parts;
  return Array.isArray(parts) ? parts.filter((p: unknown) => typeof p === 'string').join('') : '';
}

/** Text of a tool call or tool reply: parts[] for text messages, content.text for
 *  `code` (python, canvas, dalle, connectors) and `execution_output` messages. */
function toolTextOf(m: any): string {
  const fromParts = textOf(m);
  if (fromParts) return fromParts;
  // Only those two payload types carry tool text. `tether_quote` and the like are passages
  // of the user's uploaded files (myfiles_browser, file_search) and are never captured.
  const type = m?.content?.content_type;
  if (type !== 'code' && type !== 'execution_output') return '';
  return typeof m?.content?.text === 'string' ? m.content.text : '';
}

/**
 * Tool calls from the turn's messages. An assistant message addressed to a
 * tool opens a call; the tool's replies that follow fill in the search queries
 * it ran (the arguments) and the results it returned. The call message itself
 * carries no input for web.run, while code/canvas/connector calls stream their
 * payload in `content.text`.
 */
function extractToolCalls(messages: any[], answer: any, messageId: string): ToolCall[] {
  const calls: ToolCall[] = [];
  const open = new Map<string, ToolCall>();
  for (const m of messages) {
    const role = m.author?.role;
    if (role === 'assistant' && typeof m.recipient === 'string' && m.recipient !== 'all') {
      const text = toolTextOf(m).trim();
      const call: ToolCall = { id: String(m.id ?? ''), name: toolName(m.recipient), arguments: text ? parseJson(text) : undefined };
      calls.push(call);
      open.set(m.recipient, call);
    } else if (role === 'tool') {
      const name = typeof m.author?.name === 'string' ? m.author.name : 'tool';
      let call = findOpenCall(open, name);
      if (!call) {
        call = { id: String(m.id ?? ''), name: toolName(name) };
        calls.push(call);
        open.set(name, call);
      }
      absorbToolReply(call, m);
    }
  }
  if (calls.length > 0) return calls;
  // A stream that names no tool messages may still attach its search results
  // to the answer.
  const groups = answer?.metadata?.search_result_groups;
  if (Array.isArray(groups) && groups.length > 0) {
    return [{ id: `${messageId}:search`, name: 'web_search', result: { search_result_groups: groups } }];
  }
  return [];
}

function findOpenCall(open: Map<string, ToolCall>, name: string): ToolCall | undefined {
  const direct = open.get(name);
  if (direct) return direct;
  const normalized = toolName(name);
  let matched: ToolCall | undefined;
  for (const [recipient, call] of open) {
    if (recipient.startsWith(`${name}.`) || toolName(recipient) === normalized) matched = call;
  }
  return matched;
}

function absorbToolReply(call: ToolCall, m: any): void {
  const queries = m.metadata?.search_model_queries?.queries;
  if (Array.isArray(queries) && queries.length > 0 && call.arguments === undefined) {
    call.arguments = { queries };
  }
  const groups = m.metadata?.search_result_groups;
  if (Array.isArray(groups) && groups.length > 0) {
    const prev = (call.result as { search_result_groups?: unknown[] } | undefined)?.search_result_groups ?? [];
    call.result = { search_result_groups: [...prev, ...groups] };
    return;
  }
  const text = toolTextOf(m);
  if (text && call.result === undefined) call.result = text;
}

/** web.run is ChatGPT's web tool; it is recorded as web_search, the name the
 *  Claude adapter and the threat rules use for the same thing. */
function toolName(recipient: string): string {
  return recipient === 'web.run' || recipient === 'web' ? 'web_search' : recipient;
}

function parseJson(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return text;
  }
}

const UNSAFE_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

/** Navigate to the parent of `path` and return [container, key]. */
function locate(root: any, path: string): [any, string | number] | null {
  const segs = path.split('/').filter(Boolean);
  if (segs.length === 0) return null;
  // A path through a prototype key would write onto a shared prototype, not the
  // message, the same way the Perplexity patch reader refuses these keys.
  if (segs.some((seg) => UNSAFE_KEYS.has(seg))) return null;
  let obj = root;
  for (let i = 0; i < segs.length - 1; i++) {
    if (obj == null) return null;
    const k = segs[i];
    obj = Array.isArray(obj) ? obj[Number(k)] : obj[k];
  }
  if (obj == null) return null;
  const last = segs[segs.length - 1];
  return [obj, Array.isArray(obj) ? Number(last) : last];
}

function appendAt(root: any, path: string, v: any): void {
  const loc = locate(root, path);
  if (!loc) return;
  const [obj, key] = loc;
  const cur = (obj as any)[key];
  if (typeof v === 'string') {
    (obj as any)[key] = (typeof cur === 'string' ? cur : '') + v;
  } else if (Array.isArray(v) && Array.isArray(cur)) {
    (obj as any)[key] = [...cur, ...v];
  } else if (v && typeof v === 'object' && !Array.isArray(v) && cur && typeof cur === 'object') {
    (obj as any)[key] = { ...cur, ...v }; // merge (e.g. metadata) — preserves model_slug
  } else {
    (obj as any)[key] = v;
  }
}

function setAt(root: any, path: string, v: any): void {
  const loc = locate(root, path);
  if (!loc) return;
  const [obj, key] = loc;
  (obj as any)[key] = v;
}

function removeAt(root: any, path: string): void {
  const loc = locate(root, path);
  if (!loc) return;
  const [obj, key] = loc;
  if (Array.isArray(obj) && typeof key === 'number') obj.splice(key, 1);
  else delete (obj as any)[key];
}

function extractPrompt(body: any): { text: string; messages: Msg[] } {
  const messages: Msg[] = [];
  let text = '';
  for (const m of Array.isArray(body?.messages) ? body.messages : []) {
    const role = normalizeRole(m?.author?.role ?? m?.role);
    const t = coerceParts(m?.content);
    messages.push({ role, text: t });
    if (role === 'user') text = t;
  }
  return { text, messages };
}

/** Extract attachment metadata from the prompt's user messages (metadata.attachments
 *  and multimodal asset_pointer parts), joining with recent POST /backend-api/files
 *  upload metadata by file id. Never reads file contents or signed URLs. */
function extractAttachments(body: any): Attachment[] {
  const out: Attachment[] = [];
  const byId = new Map<string, Attachment>();
  const add = (a: Attachment): void => {
    if (!a.id && !a.name && !a.mediaType && a.size === undefined) return;
    if (a.id) {
      const uploaded = lookupUpload(a.id);
      if (uploaded) {
        a.name ??= uploaded.name;
        a.mediaType ??= uploaded.mediaType;
        a.size ??= uploaded.size;
      }
      const existing = byId.get(a.id);
      if (existing) {
        existing.name ??= a.name;
        existing.mediaType ??= a.mediaType;
        existing.size ??= a.size;
        return;
      }
      byId.set(a.id, a);
    }
    out.push(a);
  };

  for (const m of Array.isArray(body?.messages) ? body.messages : []) {
    if (normalizeRole(m?.author?.role ?? m?.role) !== 'user') continue;
    const rawAttachments = m?.metadata?.attachments;
    if (Array.isArray(rawAttachments)) {
      for (const item of rawAttachments) {
        if (!item || typeof item !== 'object') continue;
        add({
          id: firstNonEmptyString(item.id, item.file_id),
          name: firstNonEmptyString(item.name, item.file_name),
          mediaType: firstNonEmptyString(item.mimeType, item.mime_type, item.file_type),
          size: nonNegativeNumber(item.size ?? item.file_size),
        });
      }
    }
    const parts = m?.content?.parts;
    if (Array.isArray(parts)) {
      for (const p of parts) {
        if (!p || typeof p !== 'object') continue;
        if (typeof p.asset_pointer !== 'string' || !p.asset_pointer) continue;
        const id = p.asset_pointer.replace(/^[a-z0-9-]+:\/\//i, '');
        if (!id) continue;
        const explicitType = firstNonEmptyString(p.mimeType, p.mime_type);
        const fallbackType = p.content_type === 'image_asset_pointer' ? 'image/*' : undefined;
        const existing = byId.get(id);
        add({
          id,
          mediaType: explicitType ?? (existing?.mediaType ? undefined : fallbackType),
          size: nonNegativeNumber(p.size_bytes ?? p.size),
        });
      }
    }
  }
  return out;
}

function firstNonEmptyString(...values: unknown[]): string | undefined {
  for (const v of values) if (typeof v === 'string' && v.length > 0) return v;
  return undefined;
}

function nonNegativeNumber(value: unknown): number | undefined {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0 ? value : undefined;
}

function coerceParts(content: any): string {
  if (typeof content === 'string') return content;
  const parts = content?.parts;
  if (Array.isArray(parts)) {
    return parts.map((p: any) => (typeof p === 'string' ? p : typeof p?.text === 'string' ? p.text : '')).join('');
  }
  return '';
}

function normalizeRole(role: unknown): Msg['role'] {
  return role === 'assistant' || role === 'system' || role === 'tool' ? role : 'user';
}

// Send streams that handed their turn off, by conversation id, until the resume
// stream takes them. Bounded: an entry no resume claims (the tab closed first)
// expires, and the oldest goes first past the cap.
const HANDOFF_TTL_MS = 10 * 60_000;
const HANDOFF_MAX = 32;
const handoffs = new Map<string, { parser: ChatGptParser; at: number }>();

function parkHandoff(conversationId: string, parser: ChatGptParser): void {
  const now = Date.now();
  for (const [k, e] of handoffs) if (now - e.at > HANDOFF_TTL_MS) handoffs.delete(k);
  handoffs.delete(conversationId);
  while (handoffs.size >= HANDOFF_MAX) handoffs.delete(handoffs.keys().next().value as string);
  handoffs.set(conversationId, { parser, at: now });
}

function takeHandoff(
  conversationId: string,
  accept: (p: ChatGptParser) => boolean = () => true,
): ChatGptParser | undefined {
  const e = handoffs.get(conversationId);
  if (!e || Date.now() - e.at > HANDOFF_TTL_MS || !accept(e.parser)) return undefined;
  handoffs.delete(conversationId);
  return e.parser;
}

// Streams that record their conversation's current turn (send streams, and resume
// streams that took one over), by conversation id, while they are open.
const owners = new Map<string, Set<ChatGptParser>>();

function addOwner(conversationId: string, parser: ChatGptParser): void {
  let set = owners.get(conversationId);
  if (!set) owners.set(conversationId, (set = new Set()));
  set.add(parser);
}

function removeOwner(conversationId: string, parser: ChatGptParser): void {
  const set = owners.get(conversationId);
  if (!set) return;
  set.delete(parser);
  if (set.size === 0) owners.delete(conversationId);
}

function hasOtherOwner(conversationId: string, parser: ChatGptParser): boolean {
  const set = owners.get(conversationId);
  return set != null && [...set].some((p) => p !== parser);
}

function liveOwner(
  conversationId: string,
  parser: ChatGptParser,
  accept: (p: ChatGptParser) => boolean,
): ChatGptParser | undefined {
  const set = owners.get(conversationId);
  return set ? [...set].find((p) => p !== parser && accept(p)) : undefined;
}

// Send streams the page cancelled before their turn finished, by conversation id, so a
// resume or a conversation snapshot right after can still complete the turn.
const SNAPSHOT_SKEW_MS = 2 * 60_000;
// How long the assembler holds a closed, unfinished stream for a resume or snapshot to
// claim. Live, both follow within seconds: the resume right after the handoff event, the
// conversation JSON within about a second and a half of the cancel. Kept well under the
// worker's 30 s idle limit, since a held turn lives in memory like an open stream.
const HOLD_MS = 10_000;
const cutOff = new Map<string, { parser: ChatGptParser; at: number }>();

function parkCutOff(conversationId: string, parser: ChatGptParser): void {
  const now = Date.now();
  for (const [k, e] of cutOff) if (now - e.at > HANDOFF_TTL_MS) cutOff.delete(k);
  cutOff.delete(conversationId);
  while (cutOff.size >= HANDOFF_MAX) cutOff.delete(cutOff.keys().next().value as string);
  cutOff.set(conversationId, { parser, at: now });
}

function takeCutOff(
  conversationId: string,
  accept: (p: ChatGptParser) => boolean = () => true,
): ChatGptParser | undefined {
  const e = cutOff.get(conversationId);
  if (!e || Date.now() - e.at > HANDOFF_TTL_MS || !accept(e.parser)) return undefined;
  cutOff.delete(conversationId);
  return e.parser;
}

/** A held stream is being recorded as it stands: no resume or snapshot may take it over. */
function releaseHeld(parser: ChatGptParser): void {
  for (const map of [cutOff, handoffs]) {
    for (const [k, e] of map) if (e.parser === parser) map.delete(k);
  }
}

/**
 * The answer of the conversation's newest turn, when it is finished. ChatGPT returns the
 * messages as a `messages` list in order (current) or a `mapping` of nodes linked by
 * `parent` (older), and names the newest with `current_node`. Only that message can belong
 * to the turn in flight; an earlier finished answer is a previous turn's. The turn's
 * messages are those after its user message, and its answer is every visible answer
 * segment among them (or their merged message), as a stream's is.
 */
function finishedTurnAnswer(conv: any): { newest: any; answers: any[]; turn: any[]; userId?: string } | undefined {
  const turn: any[] = [];
  let user: any;
  if (Array.isArray(conv?.messages)) {
    const list = conv.messages
      .map((m: any) => m?.message ?? m)
      .filter((m: any) => m && typeof m === 'object');
    let i =
      typeof conv.current_node === 'string'
        ? list.findIndex((m: any) => m.id === conv.current_node)
        : list.length - 1;
    for (; i >= 0 && list[i].author?.role !== 'user'; i--) turn.unshift(list[i]);
    if (i >= 0) user = list[i];
  } else if (conv?.mapping && typeof conv.mapping === 'object' && typeof conv.current_node === 'string') {
    const seen = new Set<string>();
    for (let id: unknown = conv.current_node; typeof id === 'string' && !seen.has(id); ) {
      seen.add(id);
      const node = conv.mapping[id];
      const m = node?.message;
      if (m?.author?.role === 'user') {
        user = m;
        break;
      }
      if (m && typeof m === 'object') turn.unshift(m);
      id = node?.parent;
    }
  }
  const newest = turn[turn.length - 1];
  if (!newest || !isAnswerText(newest)) return undefined;
  if (newest.status !== 'finished_successfully' || newest.end_turn !== true) return undefined;
  const userId = typeof user?.id === 'string' ? user.id : undefined;
  return { newest, answers: answerMessages(turn), turn, userId };
}

// Pre-prompt file upload metadata (POST /backend-api/files), keyed by file_id so the
// conversation request that references it can join name/size/mediaType. Bounded by
// size and TTL; never holds file bytes or signed URLs.
const UPLOAD_TTL_MS = 10 * 60_000;
const UPLOAD_MAX = 64;
const pendingUploads = new Map<string, { attachment: Attachment; at: number }>();

function rememberUpload(attachment: Attachment): void {
  if (!attachment.id) return;
  const now = Date.now();
  for (const [k, e] of pendingUploads) if (now - e.at > UPLOAD_TTL_MS) pendingUploads.delete(k);
  pendingUploads.delete(attachment.id);
  while (pendingUploads.size >= UPLOAD_MAX) pendingUploads.delete(pendingUploads.keys().next().value as string);
  pendingUploads.set(attachment.id, { attachment, at: now });
}

function lookupUpload(id: string): Attachment | undefined {
  const e = pendingUploads.get(id);
  if (!e) return undefined;
  if (Date.now() - e.at > UPLOAD_TTL_MS) {
    pendingUploads.delete(id);
    return undefined;
  }
  return e.attachment;
}

// Completed turns recently recorded, by turn id, and which stream recorded each.
const recorded = new Map<string, { parser: ChatGptParser; at: number }>();

function markRecorded(id: string, parser: ChatGptParser): void {
  const now = Date.now();
  for (const [k, e] of recorded) if (now - e.at > HANDOFF_TTL_MS) recorded.delete(k);
  if (!recorded.has(id) && recorded.size >= HANDOFF_MAX * 4) {
    recorded.delete(recorded.keys().next().value as string);
  }
  if (!recorded.has(id)) recorded.set(id, { parser, at: now });
}

function recordedBy(id: string): ChatGptParser | undefined {
  const e = recorded.get(id);
  return e && Date.now() - e.at <= HANDOFF_TTL_MS ? e.parser : undefined;
}

/** Test hook: forget every parked handoff, open stream, cut-off stream, upload and recorded turn. */
export function resetHandoffs(): void {
  handoffs.clear();
  owners.clear();
  recorded.clear();
  cutOff.clear();
  pendingUploads.clear();
}

function isResumeUrl(url: string): boolean {
  return /\/backend-(api|anon)\/(f\/)?conversation\/resume(?:\?|$)/.test(url);
}

function isFileUploadUrl(url: string): boolean {
  return /\/backend-(api|anon)\/files(?:\?|$)/.test(url);
}

/** The conversation id of a GET .../conversation(s)/{id}, the conversation as JSON. */
function snapshotConversationId(url: string): string | undefined {
  return url.match(
    /\/backend-(api|anon)\/conversations?\/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:\?|$)/i,
  )?.[2];
}

export const chatgptAdapter: SiteAdapter = {
  name: 'chatgpt_web',
  matchesHost: (host) =>
    host === 'chatgpt.com' ||
    host.endsWith('.chatgpt.com') ||
    host === 'chat.openai.com' ||
    host.endsWith('.chat.openai.com'),
  // The message-send endpoint is a POST to /backend-(api|anon)/(f/)?conversation
  // exactly — NOT sub-resources like /conversation/init or /conversation/{id} —
  // and a handed-off turn continues on a POST to .../conversation/resume.
  // POST .../files registers an upload's metadata (name, size, file_id) before the prompt.
  // A GET of the conversation itself, as JSON, can finish a turn whose stream was cut off
  // (a background tab); any other conversation fetch records nothing.
  matchesRequest: (url, method) =>
    method.toUpperCase() === 'POST'
      ? /\/backend-(api|anon)\/((f\/)?conversation(\/resume)?|files)(?:\?|$)/.test(url)
      : method.toUpperCase() === 'GET' && snapshotConversationId(url) !== undefined,
  createParser: (reqId) => new ChatGptParser(reqId),
};

registerAdapter(chatgptAdapter);
