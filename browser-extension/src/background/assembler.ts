// Accumulates raw intercept events into completed ChatTurns, one parser per
// (tabId, reqId). No chrome.* — unit-testable. State is intentionally in-memory:
// a stream lasts seconds and the SW is kept awake while one is active; the
// DURABLE state (the delivery queue) lives in storage, not here.
//
// The state is bounded. A tab holds at most `maxPerTab` open streams and the
// worker at most `maxTotal`; a stream with no event for `maxIdleMs`, or one
// that has buffered more than `maxEntryBytes` since its last finished turn, is
// closed. Closing a stream that
// never saw `done` finalizes it the same way an aborted stream is: whatever was
// parsed becomes a best-effort partial turn (no completedAt), or nothing if the
// parser captured nothing. So a stream that never ends cannot hold memory, or
// the keepalive, forever.
//
// A parser may ask to be held after its stream closes (`holdMs`), because a
// later request can still take its turn over. A held stream is recorded when
// its time is up (`releaseDue`, which the worker runs on its own timer at
// `nextHeldDue`, and `sweep`), when its tab closes, or when room is needed;
// its parser returns no turn if another took it over, and then it is let go at
// once. Held streams count as active, so the worker stays awake for them.

import type { ChatTurn } from '../shared/types.js';
import type { InterceptEvent } from '../shared/types.js';
import { adapterForHost, type SiteAdapter, type TurnParser } from '../adapters/adapter.js';

interface Entry {
  tabId: number;
  adapter: SiteAdapter;
  parser: TurnParser;
  /** Last event time (epoch ms). */
  seenAt: number;
  /** Request body plus chunk characters buffered so far. */
  bytes: number;
}

export interface AssemblerLimits {
  maxPerTab: number;
  maxTotal: number;
  maxIdleMs: number;
  maxEntryBytes: number;
}

export const DEFAULT_LIMITS: Readonly<AssemblerLimits> = Object.freeze({
  maxPerTab: 8,
  maxTotal: 64,
  // Long reasoning turns can go quiet for a while between chunks.
  maxIdleMs: 10 * 60_000,
  maxEntryBytes: 32 * 1024 * 1024,
});

export class Assembler {
  // Map iteration order is insertion order, which makes the first entry for a
  // tab its oldest.
  private entries = new Map<string, Entry>();
  /** Closed streams waiting to be recorded, with the time they are recorded by. */
  private held = new Map<string, { tabId: number; parser: TurnParser; until: number }>();
  private readonly limits: AssemblerLimits;
  private readonly now: () => number;

  constructor(limits: Partial<AssemblerLimits> = {}, now: () => number = Date.now) {
    this.limits = { ...DEFAULT_LIMITS, ...limits };
    this.now = now;
  }

  private key(tabId: number, reqId: string): string {
    return `${tabId}:${reqId}`;
  }

  /**
   * Feed one intercept event. Returns the turns finalized by it: the stream's
   * own turn on 'done'/'error', plus any older stream closed to make room.
   */
  handle(host: string, tabId: number | undefined, event: InterceptEvent): ChatTurn[] {
    const tab = tabId ?? -1;
    const k = this.key(tab, event.reqId);
    const out: ChatTurn[] = [];

    if (event.kind === 'request') {
      // A repeated request id replaces nothing: ids are random, so a repeat is
      // not the interceptor's.
      if (this.entries.has(k)) return out;
      const adapter = adapterForHost(host);
      if (!adapter || !adapter.matchesRequest(event.url, event.method)) return out;
      this.makeRoom(tab, out);
      const parser = adapter.createParser(event.reqId);
      parser.onRequest(event.url, event.method, event.body);
      this.entries.set(k, {
        tabId: tab,
        adapter,
        parser,
        seenAt: this.now(),
        bytes: event.body?.length ?? 0,
      });
      return out;
    }

    const entry = this.entries.get(k);
    if (!entry) return out;
    entry.seenAt = this.now();

    switch (event.kind) {
      case 'chunk':
        entry.bytes += event.chunk.length;
        if (entry.bytes > this.limits.maxEntryBytes) {
          this.close(k, out);
          return out;
        }
        entry.parser.onChunk(event.chunk);
        // A long-lived stream can finish several turns before it ends. The byte
        // cap bounds one turn, not the stream's life: a turn it finished starts
        // the count again, so a downlink that stays open for a whole chat does
        // not drop every reply after the cap.
        {
          const finished = entry.parser.takeTurns?.() ?? [];
          if (finished.length > 0) {
            entry.bytes = 0;
            out.push(...finished);
          }
        }
        return out;
      case 'done':
      case 'error':
        this.close(k, out);
        return out;
    }
    return out;
  }

  /** Close every stream idle for longer than maxIdleMs. */
  sweep(): ChatTurn[] {
    const out: ChatTurn[] = [];
    const cutoff = this.now() - this.limits.maxIdleMs;
    for (const [k, e] of [...this.entries]) {
      if (e.seenAt <= cutoff) this.close(k, out);
    }
    out.push(...this.releaseDue());
    return out;
  }

  /** Record every held stream whose time is up, and let go of those another took over. */
  releaseDue(): ChatTurn[] {
    const out: ChatTurn[] = [];
    const now = this.now();
    for (const [k, h] of [...this.held]) {
      if (h.until <= now || !(h.parser.holdMs?.() ?? 0)) this.release(k, out);
    }
    return out;
  }

  /** When the next held stream is due (epoch ms), or undefined when none is held. */
  nextHeldDue(): number | undefined {
    let due: number | undefined;
    for (const h of this.held.values()) if (due === undefined || h.until < due) due = h.until;
    return due;
  }

  /** Close every stream of a tab (the tab was closed or navigated away). */
  closeTab(tabId: number): ChatTurn[] {
    const out: ChatTurn[] = [];
    for (const [k, e] of [...this.entries]) {
      if (e.tabId === tabId) this.close(k, out);
    }
    for (const [k, h] of [...this.held]) {
      if (h.tabId === tabId) this.release(k, out);
    }
    return out;
  }

  /** Number of in-flight and held streams (used to decide SW keepalive). */
  get active(): number {
    return this.entries.size + this.held.size;
  }

  private makeRoom(tabId: number, out: ChatTurn[]): void {
    const forTab = [...this.entries].filter(([, e]) => e.tabId === tabId);
    const excess = forTab.length - this.limits.maxPerTab + 1;
    if (excess > 0) {
      // Metadata-only streams make room first, oldest first; then the oldest chat streams.
      const order = [
        ...forTab.filter(([, e]) => e.parser.metadataOnly?.() === true),
        ...forTab.filter(([, e]) => e.parser.metadataOnly?.() !== true),
      ];
      for (let i = 0; i < excess; i++) this.close(order[i][0], out);
    }
    while (this.entries.size >= this.limits.maxTotal) {
      const oldest = this.entries.keys().next().value as string;
      this.close(oldest, out);
    }
  }

  private close(k: string, out: ChatTurn[]): void {
    const entry = this.entries.get(k);
    if (!entry) return;
    this.entries.delete(k);
    entry.parser.onDone();
    // Drain turns completed before the stream closed; an unfinished final turn
    // is still reported below through getTurn.
    const completed = entry.parser.takeTurns?.() ?? [];
    if (completed.length > 0) out.push(...completed);
    const hold = entry.parser.holdMs?.() ?? 0;
    if (hold > 0) {
      while (this.held.size >= this.limits.maxTotal) {
        this.release(this.held.keys().next().value as string, out);
      }
      this.held.set(k, { tabId: entry.tabId, parser: entry.parser, until: this.now() + hold });
      return;
    }
    const turn = entry.parser.getTurn();
    if (turn) out.push(turn);
  }

  private release(k: string, out: ChatTurn[]): void {
    const h = this.held.get(k);
    if (!h) return;
    this.held.delete(k);
    const turn = h.parser.getTurn();
    if (turn) out.push(turn);
  }
}
