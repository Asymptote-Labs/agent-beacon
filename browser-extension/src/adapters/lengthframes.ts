// Google's length-prefixed streaming framing, used by Gemini's StreamGenerate
// response and the processSession WebChannel downlink:
//
//   )]}'
//   <len>\n<json><len>\n<json>...
//
// The anti-XSSI prefix is optional (the WebChannel downlink omits it). Each
// length is in UTF-16 code units, which is exactly JavaScript's String.length,
// and it counts from the digit that follows the previous frame through the
// newline and the JSON that follows. Frames are fed in arbitrary network
// chunks, so a frame may arrive split anywhere, including inside a surrogate
// pair; only complete frames are returned.

const PREFIX = ")]}'";
const LENGTH = /^(\d+)\r?\n/;

export class LengthFrameParser {
  private buffer = '';
  private prefixChecked = false;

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
    // Whitespace between frames (and before the first) is not part of a frame.
    const leading = this.buffer.length - this.buffer.trimStart().length;
    if (leading > 0) this.buffer = this.buffer.slice(leading);
    if (this.buffer === '') return undefined;

    const match = LENGTH.exec(this.buffer);
    if (!match) return undefined;
    const start = match[1].length;
    const units = Number(match[1]);
    if (!Number.isSafeInteger(units) || units < 0) {
      // A corrupt length marker: drop it rather than buffer forever.
      this.buffer = this.buffer.slice(match[0].length);
      return undefined;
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
}
