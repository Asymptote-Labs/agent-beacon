// Length-prefixed JSON frame parser for Google's JSPB-over-HTTP replies.
//
// Gemini's StreamGenerate and processSession replies (#1532) and AI Studio's
// MakerSuiteService replies (#1657) share one framing: the anti-XSSI prefix
// `)]}'`, then frames of `<length>\n<json>`. The length counts UTF-16 code
// units (JavaScript String.length), not bytes, so a reply carrying an emoji or
// any other surrogate pair would split wrong under a byte-based reader.
//
// The descriptions of the protocol disagree on whether the length covers the
// newline that follows the digits, and that choice moves the start of the next
// frame by one code unit, so it cannot be guessed per stream. It is decided per
// frame instead: read the frame under each reading and keep the one that is
// valid JSON. A reply that follows the other convention still parses, and the
// frame after it starts in the right place.
//
// Nothing here throws. A frame that cannot be read stops the parser, sets
// `desynced`, and the caller keeps every frame that came before it, which is
// the "degrade gracefully" stance the adapters follow.

const PREFIX = ")]}'";

interface Frame {
  payload: string;
  /** UTF-16 code units consumed from the start of the buffer. */
  consumed: number;
}

const INVALID = Symbol('invalid frame');

function isJSON(text: string): boolean {
  if (text === '') return false;
  try {
    JSON.parse(text);
    return true;
  } catch {
    return false;
  }
}

/** What text at `pos` would be read as: a length header, the start of one, or neither. */
function nextHeader(buf: string, pos: number): 'header' | 'partial' | 'other' {
  const rest = buf.slice(pos).replace(/^[\r\n]+/, '');
  const newline = rest.indexOf('\n');
  if (newline === -1) return /^\s*\d*$/.test(rest) ? 'partial' : 'other';
  return /^\d+$/.test(rest.slice(0, newline).trim()) ? 'header' : 'other';
}

/**
 * Reads one frame from the head of `buf`, or null when it is not complete yet.
 * `final` says the stream has ended, so nothing more can arrive to settle it.
 */
function readFrame(buf: string, final: boolean): Frame | typeof INVALID | null {
  const newline = buf.indexOf('\n');
  // The length header itself is still arriving, unless what is here can never be one.
  if (newline === -1) return /^\s*\d*$/.test(buf) ? null : INVALID;
  const header = buf.slice(0, newline).trim();
  if (!/^\d+$/.test(header)) return INVALID;
  const length = Number(header);
  const start = newline + 1;
  if (length === 0) return INVALID;

  // Until the stream ends, decide only once both readings can be compared: a
  // bare number cut one unit short is still valid JSON.
  const exactReady = buf.length >= start + length;
  if (!exactReady && !final) return null;

  // The length excludes the separator: the payload is exactly `length` units.
  const exactPayload = exactReady ? buf.slice(start, start + length) : '';
  const exact = isJSON(exactPayload) ? { payload: exactPayload, consumed: start + length } : null;
  // The length includes the separator: the payload is one unit shorter.
  const shortPayload = buf.length >= start + length - 1 ? buf.slice(start, start + length - 1) : '';
  const short = isJSON(shortPayload) ? { payload: shortPayload, consumed: start + length - 1 } : null;

  if (exact && short) {
    // Only a scalar payload (a bare number) parses both ways. Keep the reading
    // after which the next frame's length header starts, preferring the exact
    // one, and wait while what follows could still turn out either way.
    const afterExact = nextHeader(buf, exact.consumed);
    if (afterExact === 'header') return exact;
    if (afterExact === 'partial' && !final) return null;
    const afterShort = nextHeader(buf, short.consumed);
    if (afterShort === 'header') return short;
    if (afterShort === 'partial' && !final) return null;
    return afterExact === 'partial' || afterShort !== 'partial' ? exact : short;
  }
  if (exact) return exact;
  if (short) return short;
  // Nothing complete yet, or a length that fits neither reading.
  return exactReady ? INVALID : null;
}

/**
 * Splits a stream of length-prefixed frames into JSON payload strings.
 *
 * Feed raw chunks with `push`, which returns every frame that is complete so
 * far, and call `flush` once when the stream ends. Frames may be split across
 * chunks at any point, including inside the digits of a length.
 */
export class LengthFrameParser {
  private buffer = '';
  private started = false;
  private lostSync = false;

  /** True once a frame could not be read; nothing after it is reported. */
  get desynced(): boolean {
    return this.lostSync;
  }

  push(chunk: string): string[] {
    this.buffer += chunk;
    return this.drain(false);
  }

  /** Drops any trailing partial frame and returns nothing further. */
  flush(): string[] {
    const out = this.drain(true);
    this.buffer = '';
    return out;
  }

  private drain(final: boolean): string[] {
    const out: string[] = [];
    if (this.lostSync) {
      this.buffer = '';
      return out;
    }
    if (!this.started) {
      const head = this.buffer.slice(0, PREFIX.length);
      // The prefix itself may be split across chunks; wait for the rest.
      if (head.length < PREFIX.length && PREFIX.startsWith(head)) return out;
      if (this.buffer.startsWith(PREFIX)) this.buffer = this.buffer.slice(PREFIX.length);
      this.started = true;
    }
    for (;;) {
      // Newlines between frames are separators, and the one after the prefix can
      // arrive in its own chunk; neither belongs to a frame.
      this.buffer = this.buffer.replace(/^[\r\n]+/, '');
      const frame = readFrame(this.buffer, final);
      if (frame === null) break;
      if (frame === INVALID) {
        this.lostSync = true;
        this.buffer = '';
        break;
      }
      this.buffer = this.buffer.slice(frame.consumed);
      out.push(frame.payload);
    }
    return out;
  }
}

/** Convenience for a whole body that is already in memory. */
export function parseLengthFrames(body: string): string[] {
  const parser = new LengthFrameParser();
  return [...parser.push(body), ...parser.flush()];
}
