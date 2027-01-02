// Google AI Studio (aistudio.google.com) adapter.
//
// AI Studio's web protocol is private and undocumented. The page calls, cross-origin,
//   POST https://alkalimakersuite-pa.clients6.google.com/$rpc/
//     google.internal.alkali.applications.makersuite.v1.MakerSuiteService/GenerateContent
// with JSON+protobuf bodies: positional arrays where proto field N is index N-1.
//
// Request: [0] "models/<id>", [1] contents, [5] system instruction. A content is
// [[part, ...], role] and a text part is [null, text].
//
// Response: one JSON document, [[frame, ...], status?], that grows as it streams.
//   frame[0][0]     candidate: [content, finishReason, ...]
//                   (one source, built from an October 2026 capture, shows the content
//                   itself at frame[0], with no candidate and no finish code; both are read)
//   frame[2]        usage so far: [0] prompt, [1] answer, [2] total, [3] cached,
//                   [7] tool-use prompt, [9] thoughts
//   frame[4][0]     generation id, when one stream interleaves several generations
// Empty slots may be elided ("[,1]"), which JSON.parse rejects.
//
// The layout comes from independent open-source clients, listed with the fixtures
// (fixtures/aistudio/README.md), not from a recording made with this repository's
// tools. An unknown shape yields a turn with what was parsed and never throws.
//
// Only the model, system instruction, prompt, answer and usage slots are read. The
// BotGuard proof ([4]), session token ([11]) and thought signatures are never copied.

import type { ChatTurn, Msg, Usage } from '../shared/types.js';
import { turnId } from '../shared/ids.js';
import { registerAdapter, type PageInfo, type SiteAdapter, type TurnParser } from './adapter.js';

const RPC_HOST = /-pa\.clients6\.google\.com$/;
const RPC_PATH = '/$rpc/google.internal.alkali.applications.makersuite.v1.MakerSuiteService/GenerateContent';
/** A long output being continued: more frames follow. */
const FINISH_CONTINUING = 22;

/** Splits the growing root array into its frames, restoring elided slots to null. */
class FrameScanner {
  private depth = 0;
  private rootIndex = 0;
  private inString = false;
  private escaped = false;
  /** Last structural character, to spot an elided slot. */
  private prev = '';
  private parts: string[] = [];
  /** The root array closed: the whole document arrived, so the stream was not cut off. */
  closed = false;
  /** Text of the root slots after the frames (the trailing status), capped. */
  private trailing = '';

  /** A non-null status followed the frames: the reply ended with an error. */
  get errorStatus(): boolean {
    const text = this.trailing.trim();
    return text !== '' && text !== 'null';
  }

  push(chunk: string): unknown[] {
    const frames: unknown[] = [];
    // Characters since `from` belong to the current frame and are not in `parts` yet.
    let from = 0;
    const take = (to: number): void => {
      if (this.depth >= 3 && this.rootIndex === 0) this.parts.push(chunk.slice(from, to));
      from = to;
    };
    for (let i = 0; i < chunk.length; i++) {
      const c = chunk[i];
      if (this.rootIndex > 0 && this.depth >= 1 && this.trailing.length < 256) {
        const rootEnd = this.depth === 1 && !this.inString && c === ']';
        if (!rootEnd) this.trailing += c;
      }
      if (this.inString) {
        if (this.escaped) this.escaped = false;
        else if (c === '\\') this.escaped = true;
        else if (c === '"') this.inString = false;
        continue;
      }
      if (c === ' ' || c === '\n' || c === '\r' || c === '\t') continue;
      // Skips an anti-XSSI prefix such as )]}'.
      if (this.depth === 0 && c !== '[') continue;
      const elided = (c === ',' && (this.prev === '[' || this.prev === ',')) || (c === ']' && this.prev === ',');
      if (elided && this.depth >= 3) {
        take(i);
        if (this.rootIndex === 0) this.parts.push('null');
      }
      this.prev = c;
      if (c === '"') this.inString = true;
      else if (c === ',' && this.depth === 1) this.rootIndex++;
      else if (c === '[' || c === '{') {
        this.depth++;
        if (this.depth === 3) from = i;
      } else if (c === ']' || c === '}') {
        if (this.depth === 3) {
          take(i + 1);
          const frame = parseJson(this.parts.join(''));
          if (frame !== undefined) frames.push(frame);
          this.parts = [];
        }
        this.depth--;
        if (this.depth === 0) this.closed = true;
      }
    }
    take(chunk.length);
    return frames;
  }
}

/** A chat the page has not saved yet has no id in its URL, so its turns share one made up for the tab. */
const unsavedChats = new Map<number, string>();
const MAX_UNSAVED_CHATS = 64;

// The tab-to-chat ids must outlive a service-worker restart: MV3 stops an idle worker after
// about 30 s, often between two turns of one chat. The adapter stays free of extension APIs;
// the worker hands it a store backed by storage.session (`useAiStudioStateStore`), which also
// lives only as long as the browser session, like the tab ids it is keyed by.

export interface AiStudioStateStore {
  load(): Promise<unknown>;
  save(state: [number, string][]): Promise<void> | void;
}

export const AISTUDIO_STATE_KEY = 'aistudio_unsaved_chats';

let stateStore: AiStudioStateStore | undefined;

/**
 * Persist the unsaved-chat ids through `store` and merge what it already holds. A turn's
 * session id is settled in getTurn, after its stream, so a request that arrives while the
 * stored ids are still loading still joins its chat.
 */
export function useAiStudioStateStore(store: AiStudioStateStore | undefined): Promise<void> {
  stateStore = store;
  if (!store) return Promise.resolve();
  return store.load().then(restoreUnsavedChats, () => undefined);
}

function restoreUnsavedChats(raw: unknown): void {
  if (!Array.isArray(raw)) return;
  // Ids given by this worker are newer than anything stored before it started.
  const learned = [...unsavedChats];
  unsavedChats.clear();
  for (const e of raw) {
    if (!Array.isArray(e) || !Number.isSafeInteger(e[0]) || typeof e[1] !== 'string') continue;
    if (!e[1].startsWith('aistudio-unsaved-')) continue;
    unsavedChats.delete(e[0]);
    unsavedChats.set(e[0], e[1]);
  }
  for (const [tab, id] of learned) {
    unsavedChats.delete(tab);
    unsavedChats.set(tab, id);
  }
  while (unsavedChats.size > MAX_UNSAVED_CHATS) unsavedChats.delete(unsavedChats.keys().next().value as number);
}

function persistUnsavedChats(): void {
  if (!stateStore) return;
  try {
    void Promise.resolve(stateStore.save([...unsavedChats])).catch(() => undefined);
  } catch {
    // A failed write only costs the ids after a restart.
  }
}

/** The tab closed: its unsaved chat cannot get another turn. */
export function forgetUnsavedChat(tabId: number): void {
  if (unsavedChats.delete(tabId)) persistUnsavedChats();
}

function unsavedChatId(tabId: number, reqId: string, firstTurn: boolean): string {
  const known = unsavedChats.get(tabId);
  if (known && !firstTurn) return known;
  const id = `aistudio-unsaved-${reqId}`;
  unsavedChats.delete(tabId);
  unsavedChats.set(tabId, id);
  if (unsavedChats.size > MAX_UNSAVED_CHATS) unsavedChats.delete(unsavedChats.keys().next().value as number);
  persistUnsavedChats();
  return id;
}

function savedChatId(path: string): string | undefined {
  const id = /\/prompts\/([^/]+)/.exec(path)?.[1];
  return id && id !== 'new_chat' ? id : undefined;
}

class AiStudioParser implements TurnParser {
  private readonly scanner = new FrameScanner();
  private readonly startedAt = Date.now();
  private sessionId = '';
  private model?: string;
  private promptText = '';
  private inputMessages: Msg[] = [];
  private generation?: string;
  private text = '';
  private usage: Usage = {};
  private finished = false;
  /** Frames carried the content at frame[0], with no candidate and so no finish code. */
  private shallow = false;
  private firstTurn = false;

  constructor(
    private readonly reqId: string,
    private readonly page: PageInfo,
  ) {}

  onRequest(_url: string, _method: string, body: string | null): void {
    const request = parseJson(body);
    const contents = arrayAt(request, 1);
    const last = contents[contents.length - 1];
    if (Array.isArray(last) && last[1] === 'user') this.promptText = visibleText(last);
    const system = visibleText(at(request, 5));
    if (system) this.inputMessages.push({ role: 'system', text: system });
    if (this.promptText) this.inputMessages.push({ role: 'user', text: this.promptText });
    const model = at(request, 0);
    if (typeof model === 'string' && model) this.model = model.replace(/^models\//, '');
    this.firstTurn = contents.length === 1;
    // An unsaved chat's id is settled in getTurn, once ids stored before a restart have loaded.
    this.sessionId = savedChatId(this.page.path) ?? '';
  }

  onChunk(chunk: string): void {
    for (const frame of this.scanner.push(chunk)) this.readFrame(frame);
  }

  onDone(): void {
    // The shallow layout has no finish code; a document that closed was not cut off.
    if (this.shallow && this.scanner.closed && !this.scanner.errorStatus) this.finished = true;
  }

  getTurn(): ChatTurn | null {
    if (!this.promptText && !this.text) return null;
    if (!this.sessionId) this.sessionId = unsavedChatId(this.page.tabId, this.reqId, this.firstTurn);
    return {
      site: 'ai_studio_web',
      sessionId: this.sessionId,
      turnId: turnId(this.sessionId, `r${this.reqId}`),
      requestModel: this.model,
      promptText: this.promptText,
      inputMessages: this.inputMessages,
      outputMessages: this.text ? [{ role: 'assistant', text: this.text }] : [],
      responseText: this.text,
      toolCalls: [],
      usage: this.usage,
      startedAt: this.startedAt,
      completedAt: this.finished ? Date.now() : undefined,
      captureMode: 'sse',
    };
  }

  private readFrame(frame: unknown): void {
    // A role string at frame[0][1] means frame[0] is the content itself, [parts, role],
    // rather than the candidate list.
    const shallow = typeof at(frame, 0, 1) === 'string';
    if (shallow) this.shallow = true;
    const candidate = shallow ? undefined : at(frame, 0, 0);
    const content = shallow ? at(frame, 0) : at(candidate, 0);
    const generation = at(frame, 4, 0);
    if (typeof generation === 'string' && generation) {
      // The page shows one of the interleaved generations: the first with content.
      if (!this.generation && (shallow ? content : candidate) !== undefined) this.generation = generation;
      if (generation !== this.generation) return;
    }
    this.text += visibleText(content);
    const finish = at(candidate, 1);
    if (typeof finish === 'number' && finish !== 0 && finish !== FINISH_CONTINUING) this.finished = true;
    const usage = at(frame, 2);
    if (Array.isArray(usage)) this.usage = readUsage(usage);
  }
}

/** Counts as the Gemini API defines them: the prompt includes cached tokens, the answer excludes thoughts. */
function readUsage(counts: unknown[]): Usage {
  const count = (i: number): number | undefined => {
    const n = counts[i];
    return typeof n === 'number' && Number.isSafeInteger(n) && n >= 0 ? n : undefined;
  };
  const [prompt, answer, total, cached, tools, thoughts] = [0, 1, 2, 3, 7, 9].map(count);
  if (prompt === undefined) return {};
  const input = prompt + (tools ?? 0);
  const usage: Usage = { inputTokens: Math.max(0, input - (cached ?? 0)) };
  // A zero slot may be omitted; the total then still gives the output.
  if (answer !== undefined) usage.outputTokens = answer + (thoughts ?? 0);
  else if (total !== undefined && total >= input) usage.outputTokens = total - input;
  if (cached !== undefined) usage.cacheReadInputTokens = cached;
  return usage;
}

/** A content's text parts joined, without the model's thoughts. */
function visibleText(content: unknown): string {
  return arrayAt(content, 0)
    .filter((part) => typeof at(part, 1) === 'string' && !isThought(part))
    .map((part) => at(part, 1) as string)
    .join('');
}

/** Index 12 marks a thought in recent captures; the other two are flags older clients report. */
function isThought(part: unknown): boolean {
  const flag = at(part, 12);
  return flag === 1 || flag === true || at(part, 10) === true || at(part, 0) === true;
}

function at(value: unknown, ...path: number[]): unknown {
  let current = value;
  for (const index of path) current = Array.isArray(current) ? current[index] : undefined;
  return current ?? undefined;
}

function arrayAt(value: unknown, index: number): unknown[] {
  const found = at(value, index);
  return Array.isArray(found) ? found : [];
}

function parseJson(text: string | null): unknown {
  try {
    return JSON.parse(text ?? '');
  } catch {
    return undefined;
  }
}

/** Test hook: forget the ids given to unsaved chats, and drop the store. */
export function resetUnsavedChats(): void {
  unsavedChats.clear();
  stateStore = undefined;
}

export const aiStudioAdapter: SiteAdapter = {
  name: 'ai_studio_web',
  matchesHost: (host) => host === 'aistudio.google.com',
  matchesRequest: (url, method) => {
    if (method.toUpperCase() !== 'POST') return false;
    try {
      const target = new URL(url);
      return target.protocol === 'https:' && RPC_HOST.test(target.hostname) && target.pathname === RPC_PATH;
    } catch {
      return false;
    }
  },
  createParser: (reqId, page) => new AiStudioParser(reqId, page ?? { tabId: -1, path: '' }),
};

registerAdapter(aiStudioAdapter);
