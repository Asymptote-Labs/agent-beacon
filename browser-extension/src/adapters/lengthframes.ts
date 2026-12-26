// Google's length-prefixed streaming framing, used by Gemini's StreamGenerate
// response and the processSession WebChannel downlink:
//
//   )]}'
//   <len>\n<json><len>\n<json>...
//
// The anti-XSSI prefix is optional (the WebChannel downlink omits it). Each
// length is in UTF-16 code units, which is exactly JavaScript's String.length.
// The two transports count from different places:
//
// - 'newline' (StreamGenerate, like batchexecute): the count starts at the
//   newline after the digits, so it covers that newline and the JSON.
// - 'payload' (the WebChannel downlink, Closure's ChannelRequest): the count
//   starts after the newline and covers the JSON only.
//
// Frames are fed in arbitrary network chunks, so a frame may arrive split
// anywhere, including inside a surrogate pair; only complete frames are
// returned. A buffer that stops starting with a length line (a miscounted
// frame, an unexpected framing) is skipped forward to the next run of digits
// followed by a newline, so one bad frame never stalls the stream for good.
// JSON never holds a raw newline inside a string, so in Google's compact
// frames that can only be a length line.

const PREFIX = ")]}'";
const LENGTH = /^(\d+)\r?\n/;
/** Digits that may still be followed by the rest of a length line. */
const PARTIAL_LENGTH = /^\d*\r?$/;
/** The next length line after a frame boundary was lost. */
const NEXT_LENGTH = /\d+\r?\n/;
/** One frame, in UTF-16 code units. Matches the desktop Gemini reader. */
const MAX_FRAME = 8 << 20;

export type LengthCount = 'newline' | 'payload';

export class LengthFrameParser {
  private buffer = '';
  private prefixChecked = false;
  private readonly count: LengthCount;

  constructor(count: LengthCount = 'newline') {
    this.count = count;
  }

  /** Push a raw chunk; returns the JSON values of any frames it completed. */
  push(chunk: string): unknown[] {
    this.buffer += chunk;
    this.stripPrefix();
    const out: unknown[] = [];
    for (;;) {
      const value = this.next();
      if (value === undefined) break;
      out.push(value);
    }
    return out;
  }

  /** Flush any trailing complete frame (call on stream end). */
  flush(): unknown[] {
    this.stripPrefix();
    const out: unknown[] = [];
    for (;;) {
      const value = this.next();
      if (value === undefined) break;
      out.push(value);
    }
    return out;
  }

  private stripPrefix(): void {
    if (this.prefixChecked) return;
    // Wait until enough leading text is buffered to tell whether the prefix is there.
    if (this.buffer.length < PREFIX.length && PREFIX.startsWith(this.buffer)) return;
    if (this.buffer.startsWith(PREFIX)) this.buffer = this.buffer.slice(PREFIX.length);
    this.prefixChecked = true;
  }

  /** The next complete frame's value, or undefined when more text is needed. */
  private next(): unknown | undefined {
    // A partly arrived anti-XSSI prefix is not a lost frame boundary.
    if (!this.prefixChecked) return undefined;
    // Whitespace between frames (and before the first) is not part of a frame.
    const leading = this.buffer.length - this.buffer.trimStart().length;
    if (leading > 0) this.buffer = this.buffer.slice(leading);
    if (this.buffer === '') return undefined;

    const match = LENGTH.exec(this.buffer);
    if (!match) {
      if (PARTIAL_LENGTH.test(this.buffer)) return undefined;
      // Lost the frame boundary: skip to the next length line. The skipped
      // text counts as one unreadable frame, so the caller keeps reading.
      this.resync();
      return this.buffer === '' ? undefined : null;
    }
    const start = this.count === 'payload' ? match[0].length : match[1].length;
    const units = Number(match[1]);
    if (!Number.isSafeInteger(units) || units < 0 || units > MAX_FRAME) {
      // A corrupt or oversized length: drop it rather than buffer forever.
      this.buffer = this.buffer.slice(match[0].length);
      return null;
    }
    if (this.buffer.length < start + units) return undefined;

    const payload = this.buffer.slice(start, start + units);
    this.buffer = this.buffer.slice(start + units);
    try {
      return JSON.parse(payload);
    } catch {
      // An unreadable frame is skipped; a later frame may still be good.
      return null;
    }
  }

  /** Drop text up to the next length line; keep a trailing partial one. */
  private resync(): void {
    const next = NEXT_LENGTH.exec(this.buffer);
    if (next) {
      this.buffer = this.buffer.slice(next.index);
      return;
    }
    // Keep trailing digits: they may be the start of the next length line.
    this.buffer = /\d*\r?$/.exec(this.buffer)?.[0] ?? '';
  }
}
