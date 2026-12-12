// Gemini (gemini.google.com) adapter.
//
// Gemini's web protocol is private and undocumented. Two transports are read:
//
// 1. StreamGenerate, a POST to
//    /_/BardChatUi/data/assistant.lamda.BardFrontendService/StreamGenerate.
//    Its form body carries f.req=<JSON [null, "<JSON inner array>"]>; the
//    prompt is inner[0][0] and inner[2] is [cid, rid, rcid, ...] with empty
//    strings for a new chat. The answer is a length-prefixed stream:
//      )]}'
//      <len>\n<json>...
//    where each frame holds ["wrb.fr", null, "<inner JSON string>", ...] rows.
//    The inner body (parsed a second time) carries the same JSPB layout as
//    processSession: body[1][0] cid, body[1][1] rid, body[4] candidates,
//    cand[0] rcid, cand[1][0] answer text, cand[8][0] === 2 complete, and
//    body[42] the routed model name when present.
//
// 2. processSession, a WebChannel to
//    https://geminiweb-pa.clients6.google.com/v1/processSession, which some
//    accounts started using in 2026. The prompt arrives on an uplink POST as
//    [null, [1, null×7, [prompt]]] in a reqN___data__ form field; the answer
//    streams on a long-lived downlink GET. Downlink frames are also
//    <len>\n<json>, holding [[aid, payload], ...], but as in Closure's
//    WebChannel the length counts the JSON only, where StreamGenerate's also
//    counts the newline (see lengthframes.ts). The generation root sits at
//    message[1][6][i][3][3] and marks a finished reply with
//    root[25] === "response_committed". A downlink can carry several replies.
//
// The current capture is synthetic (fixtures/gemini/README.md): the frames
// follow the documented shapes but were not recorded from a live account. The
// parser is defensive: an unknown shape yields a turn with what was parsed and
// never throws.
//
// Only prompt and answer text are read. The at/SNlM0e token, cookies, auth
// headers, WIZ_global_data API key and account email are never copied into a
// turn.

import type { ChatTurn, Msg } from '../shared/types.js';
import { registerAdapter, type SiteAdapter, type TurnParser } from './adapter.js';
import { LengthFrameParser } from './lengthframes.js';
import { turnId } from '../shared/ids.js';

type Transport = 'none' | 'stream' | 'uplink' | 'downlink';

interface Builder {
  key: string;
  cid: string;
  rid: string;
  rcid: string;
  text: string;
  firstSeenAt: number;
  complete: boolean;
  emitted: boolean;
}

const STREAM_KEY = '\u0000stream';
/** Replies a downlink remembers having recorded, so a late frame for one is ignored. */
const MAX_EMITTED_KEYS = 256;

class GeminiParser implements TurnParser {
  private frames = new LengthFrameParser('newline');
  private transport: Transport = 'none';
  private builders = new Map<string, Builder>();
  private emittedKeys = new Set<string>();
  private completedTurns: ChatTurn[] = [];
  private reqId: string;
  private sessionKey = '';
  private requestCid = '';
  private promptText = '';
  private inputMessages: Msg[] = [];
  private model?: string;
  private startedAt = Date.now();

  constructor(reqId: string) {
    this.reqId = reqId;
  }

  onRequest(url: string, method: string, body: string | null): void {
    const target = safeUrl(url);
    if (!target) return;
    if (isStreamGenerate(target)) {
      this.transport = 'stream';
      this.readStreamRequest(body);
      return;
    }
    if (!isProcessSession(target)) return;
    this.sessionKey = channelSessionKey(target);
    if (method.toUpperCase() === 'GET') {
      this.transport = 'downlink';
      this.frames = new LengthFrameParser('payload');
      return;
    }
    this.transport = 'uplink';
    this.readUplinkRequest(body);
  }

  onChunk(chunk: string): void {
    if (this.transport === 'stream') {
      for (const frame of this.frames.push(chunk)) this.readStreamFrame(frame);
    } else if (this.transport === 'downlink') {
      for (const frame of this.frames.push(chunk)) this.readDownlinkFrame(frame);
    }
  }

  onDone(): void {
    if (this.transport === 'stream') {
      for (const frame of this.frames.flush()) this.readStreamFrame(frame);
    } else if (this.transport === 'downlink') {
      for (const frame of this.frames.flush()) this.readDownlinkFrame(frame);
      // A downlink that closed before a response_committed still yields the
      // replies it had, as unfinished turns.
      for (const builder of [...this.builders.values()]) this.emit(builder, undefined);
    }
  }

  /** Turns a long-lived downlink completed before it closed. */
  takeTurns(): ChatTurn[] {
    return this.completedTurns.splice(0);
  }

  getTurn(): ChatTurn | null {
    // An uplink is a prompt awaiting its answer on the downlink; the handshake
    // (count=0) and other non-generating requests record nothing of their own.
    if (this.transport === 'uplink' || this.transport === 'none') return null;
    // Downlink replies were drained by takeTurns as they completed (and as
    // partials on close); there is no single final turn left to read.
    if (this.transport === 'downlink') return null;

    const builder = this.streamBuilder();
    if (!builder && !this.promptText) return null;
    const completedAt = builder?.complete ? Date.now() : undefined;
    return this.makeTurn(builder, completedAt, this.promptText);
  }

  private streamBuilder(): Builder | undefined {
    return this.builders.get(STREAM_KEY);
  }

  private readStreamRequest(body: string | null): void {
    const form = formOf(body);
    const raw = form?.get('f.req');
    if (!raw) return;
    const outer = parseJson(raw);
    if (!Array.isArray(outer) || typeof outer[1] !== 'string') return;
    const inner = parseJson(outer[1]);
    if (!Array.isArray(inner)) return;
    const prompt = valueAt(inner, [0, 0]);
    if (typeof prompt === 'string' && prompt) {
      this.promptText = prompt;
      this.inputMessages = [{ role: 'user', text: prompt }];
    }
    const meta = inner[2];
    if (Array.isArray(meta) && typeof meta[0] === 'string') this.requestCid = meta[0];
  }

  private readUplinkRequest(body: string | null): void {
    const form = formOf(body);
    if (!form) return;
    for (const [name, value] of form) {
      if (!/^req\d+___data__$/.test(name)) continue;
      const prompt = uplinkPrompt(parseJson(value));
      if (prompt === undefined) continue;
      this.promptText = prompt;
      this.inputMessages = prompt ? [{ role: 'user', text: prompt }] : [];
      if (this.sessionKey) parkPrompt(this.sessionKey, prompt);
    }
  }

  private readStreamFrame(frame: unknown): void {
    for (const row of streamRows(frame)) {
      if (!Array.isArray(row) || row[0] !== 'wrb.fr') continue;
      // Error rows put their code at row[5][2][0][1][0]; a malformed row simply
      // leaves the turn with whatever earlier frames carried.
      if (typeof row[2] !== 'string') continue;
      const inner = parseJson(row[2]);
      if (Array.isArray(inner)) this.consumeRoot(inner, this.transport);
    }
  }

  private readDownlinkFrame(frame: unknown): void {
    if (!Array.isArray(frame)) return;
    for (const item of frame) {
      if (!Array.isArray(item) || item.length < 2) continue;
      const payload = item[1];
      if (!Array.isArray(payload)) continue;
      // payload is the WebChannel value: values[0] is the message envelope.
      const message = payload[0];
      if (!Array.isArray(message)) continue;
      // The end frame is [null, null, null, []].
      if (message.length === 4 && message[1] === null && Array.isArray(message[3])) {
        for (const builder of [...this.builders.values()]) {
          this.emit(builder, builder.complete ? Date.now() : undefined);
        }
        continue;
      }
      const items = valueAt(message, [1, 6]);
      if (!Array.isArray(items)) continue;
      for (const entry of items) {
        const root = valueAt(entry, [3, 3]);
        if (Array.isArray(root)) this.consumeRoot(root, this.transport);
      }
    }
  }

  private consumeRoot(root: unknown[], transport: Transport): void {
    if (!Array.isArray(root)) return;
    const cid = stringAt(root, [1, 0]) ?? this.requestCid;
    const rid = stringAt(root, [1, 1]) ?? '';
    const candidates = Array.isArray(root[4]) ? root[4] : [];
    let bestText = '';
    let best: unknown[] | undefined;
    let complete = false;
    for (const candidate of candidates) {
      if (!Array.isArray(candidate)) continue;
      const text = stringAt(candidate, [1, 0]) ?? '';
      // Frames carry the full text so far, and it can change mid-stream; keep
      // the longest snapshot.
      if (best === undefined || text.length >= bestText.length) {
        best = candidate;
        bestText = text;
      }
      if (Array.isArray(candidate[8]) && candidate[8][0] === 2) complete = true;
    }
    const rcid = stringAt(best, [0]) ?? '';
    const model = typeof root[42] === 'string' ? root[42] : undefined;
    // A reply is named by its response id; its first frame can come before any
    // candidate, so the candidate id is only a fallback. A downlink frame that
    // names no reply and carries no text has nothing to record.
    const replyId = rid || rcid;
    if (transport === 'downlink' && !replyId && !bestText) return;
    const key = transport === 'stream' ? STREAM_KEY : `${cid}\u0000${replyId}`;
    // A frame for a reply already recorded (a repeated commit, trailing
    // metadata) must not record it again or take another reply's prompt.
    if (this.emittedKeys.has(key)) return;
    let builder = this.builders.get(key);
    if (!builder) {
      builder = { key, cid, rid, rcid, text: '', firstSeenAt: Date.now(), complete: false, emitted: false };
      this.builders.set(key, builder);
    }
    if (cid) builder.cid = cid;
    if (rid) builder.rid = rid;
    if (rcid) builder.rcid = rcid;
    if (bestText.length > builder.text.length) builder.text = bestText;
    if (complete) builder.complete = true;
    if (model) this.model = model;
    if (cid) this.requestCid = cid;
    if (transport === 'downlink' && root[25] === 'response_committed') this.emit(builder, Date.now());
  }

  private emit(builder: Builder, completedAt: number | undefined): void {
    if (builder.emitted) return;
    builder.emitted = true;
    this.builders.delete(builder.key);
    this.emittedKeys.add(builder.key);
    while (this.emittedKeys.size > MAX_EMITTED_KEYS) {
      this.emittedKeys.delete(this.emittedKeys.values().next().value as string);
    }
    // Every finished reply answers the oldest parked prompt, text or not: an
    // error, abort or blocked answer that left its prompt parked would pair
    // every later reply in the session with the prompt before its own. A reply
    // with no text is still recorded, as its prompt alone.
    const prompt = takePrompt(this.sessionKey);
    // The downlink can stay open for many turns. Its open time is not the
    // start of each reply, even when we never saw the matching uplink.
    const turn = this.makeTurn(builder, completedAt, prompt?.text ?? '', prompt?.at ?? builder.firstSeenAt);
    if (turn) this.completedTurns.push(turn);
  }

  private makeTurn(
    builder: Builder | undefined,
    completedAt: number | undefined,
    prompt: string,
    startedAt = this.startedAt,
  ): ChatTurn | null {
    const text = builder?.text ?? '';
    if (!text && !prompt) return null;
    const sessionId = builder?.cid || this.requestCid || this.sessionKey || `gemini-unknown-${this.reqId}`;
    const turnKey = builder?.rcid || builder?.rid || `r${this.reqId}`;
    return {
      site: 'gemini_web',
      sessionId,
      turnId: turnId(sessionId, turnKey),
      requestModel: this.model,
      responseModel: this.model,
      promptText: prompt,
      inputMessages: prompt ? [{ role: 'user', text: prompt }] : [],
      outputMessages: text ? [{ role: 'assistant', text }] : [],
      responseText: text,
      toolCalls: [],
      usage: {}, // Gemini's web streams report no token counts
      startedAt,
      completedAt,
      captureMode: 'sse',
    };
  }
}

function formOf(body: string | null): URLSearchParams | undefined {
  if (!body) return undefined;
  try {
    return new URLSearchParams(body);
  } catch {
    return undefined;
  }
}

function parseJson(text: unknown): unknown {
  if (typeof text !== 'string') return undefined;
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

/** Navigate a JSPB array by a sequence of numeric/string keys. */
function valueAt(value: unknown, path: readonly (string | number)[]): unknown {
  let current: unknown = value;
  for (const key of path) {
    if (Array.isArray(current) && typeof key === 'number') current = current[key];
    else if (current && typeof current === 'object' && typeof key === 'string')
      current = (current as Record<string, unknown>)[key];
    else return undefined;
  }
  return current;
}

function stringAt(value: unknown, path: readonly (string | number)[]): string | undefined {
  const found = valueAt(value, path);
  return typeof found === 'string' ? found : undefined;
}

/** The wrb.fr rows of a StreamGenerate frame. */
function streamRows(frame: unknown): unknown[] {
  if (!Array.isArray(frame)) return [];
  if (frame[0] === 'wrb.fr') return [frame];
  return frame.filter((row) => Array.isArray(row));
}

/** The prompt in a processSession uplink message: [null, [1, null×7, [prompt]]]. */
function uplinkPrompt(value: unknown, depth = 0): string | undefined {
  if (depth > 4 || !Array.isArray(value)) return undefined;
  const message = Array.isArray(value[1]) && value[0] == null ? value[1] : value;
  if (Array.isArray(message) && message[0] === 1) {
    const input = message[8];
    if (Array.isArray(input) && typeof input[0] === 'string') return input[0];
  }
  for (const item of value) {
    if (!Array.isArray(item)) continue;
    const found = uplinkPrompt(item, depth + 1);
    if (found !== undefined) return found;
  }
  return undefined;
}

function safeUrl(url: string): URL | undefined {
  try {
    return new URL(url, 'https://gemini.google.com/');
  } catch {
    return undefined;
  }
}

function isStreamGenerate(url: URL): boolean {
  return url.pathname.includes('/assistant.lamda.BardFrontendService/StreamGenerate');
}

function isProcessSession(url: URL): boolean {
  return url.host === 'geminiweb-pa.clients6.google.com' && url.pathname === '/v1/processSession';
}

function channelSessionKey(url: URL): string {
  return url.searchParams.get('gsessionid') || url.searchParams.get('SID') || '';
}

// Prompts arrive on an uplink and answers on a separate long-lived downlink,
// correlated by the WebChannel session. Bounded like the other parked state: an
// answer that never arrives expires, and the oldest session goes first past the
// cap.
const PROMPT_TTL_MS = 10 * 60_000;
const PROMPT_MAX_SESSIONS = 32;
const PROMPT_MAX_PER_SESSION = 16;
// Each prompt expires by its own age, so an old unanswered prompt never
// expires a newer one queued behind it.
interface PendingPrompt {
  text: string;
  at: number;
}

const pendingPrompts = new Map<string, PendingPrompt[]>();

/** Drop a session's expired prompts; forget the session once none are left. */
function expirePrompts(sessionKey: string, now: number): void {
  const queue = pendingPrompts.get(sessionKey);
  if (!queue) return;
  while (queue.length > 0 && now - queue[0].at > PROMPT_TTL_MS) queue.shift();
  if (queue.length === 0) pendingPrompts.delete(sessionKey);
}

function parkPrompt(sessionKey: string, prompt: string): void {
  if (!sessionKey || !prompt) return;
  const now = Date.now();
  for (const key of [...pendingPrompts.keys()]) expirePrompts(key, now);
  let queue = pendingPrompts.get(sessionKey);
  if (!queue) {
    while (pendingPrompts.size >= PROMPT_MAX_SESSIONS) {
      pendingPrompts.delete(pendingPrompts.keys().next().value as string);
    }
    queue = [];
    pendingPrompts.set(sessionKey, queue);
  }
  queue.push({ text: prompt, at: now });
  while (queue.length > PROMPT_MAX_PER_SESSION) queue.shift();
}

function takePrompt(sessionKey: string): PendingPrompt | undefined {
  if (!sessionKey) return undefined;
  expirePrompts(sessionKey, Date.now());
  const queue = pendingPrompts.get(sessionKey);
  const prompt = queue?.shift();
  if (queue && queue.length === 0) pendingPrompts.delete(sessionKey);
  return prompt;
}

/** Test hook: forget every prompt parked for a processSession downlink. */
export function resetPrompts(): void {
  pendingPrompts.clear();
}

export const geminiAdapter: SiteAdapter = {
  name: 'gemini_web',
  matchesHost: (host) => host === 'gemini.google.com',
  matchesRequest: (url, method) => {
    const target = safeUrl(url);
    if (!target) return false;
    if (method.toUpperCase() === 'POST' && isStreamGenerate(target)) return true;
    return isProcessSession(target) && (method.toUpperCase() === 'POST' || method.toUpperCase() === 'GET');
  },
  createParser: (reqId) => new GeminiParser(reqId),
};

registerAdapter(geminiAdapter);
