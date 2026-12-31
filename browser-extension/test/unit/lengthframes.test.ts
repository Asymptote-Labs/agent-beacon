import { describe, it, expect } from 'vitest';
import { LengthFrameParser } from '../../src/adapters/lengthframes.js';

/** One frame as Google writes it: length in UTF-16 units, counting the newline. */
function frame(value: unknown): string {
  const json = JSON.stringify(value);
  return `${json.length + 1}\n${json}`;
}

function feed(text: string, chunkSize = 1): unknown[] {
  const parser = new LengthFrameParser();
  const out: unknown[] = [];
  for (let i = 0; i < text.length; i += chunkSize) out.push(...parser.push(text.slice(i, i + chunkSize)));
  out.push(...parser.flush());
  return out;
}

describe('LengthFrameParser', () => {
  it('parses one prefixed frame', () => {
    expect(feed(`)]}'\n\n${frame([['wrb.fr', null, '{}']])}`)).toEqual([[['wrb.fr', null, '{}']]]);
  });

  it('parses several frames, with or without the anti-XSSI prefix', () => {
    const text = frame({ a: 1 }) + frame([2]) + frame('three');
    expect(feed(text, 3)).toEqual([{ a: 1 }, [2], 'three']);
    expect(feed(`)]}'${text}`, 3)).toEqual([{ a: 1 }, [2], 'three']);
  });

  it('counts UTF-16 code units, which differ from UTF-8 bytes', () => {
    // "café ☕ 😀" is 9 UTF-16 code units but 14 UTF-8 bytes.
    const value = ['café ☕ 😀'];
    const text = frame(value);
    expect(text.slice(text.indexOf('\n') + 1)).toBe(JSON.stringify(value));
    expect(JSON.stringify(value).length).not.toBe(Buffer.byteLength(JSON.stringify(value)));
    for (const size of [1, 2, 5, 17, 100]) expect(feed(text, size)).toEqual([value]);
  });

  it('waits for a frame split inside a surrogate pair', () => {
    const value = ['😀'];
    const text = frame(value);
    const parser = new LengthFrameParser();
    const cut = text.indexOf('😀') + 1; // between the surrogate halves
    expect(parser.push(text.slice(0, cut))).toEqual([]);
    expect(parser.push(text.slice(cut))).toEqual([value]);
  });

  it('keeps a truncated frame buffered instead of throwing', () => {
    const text = frame({ ok: true });
    const parser = new LengthFrameParser();
    expect(parser.push(text.slice(0, text.length - 2))).toEqual([]);
    expect(parser.flush()).toEqual([]);
  });

  it('counts from after the newline for the WebChannel downlink', () => {
    const payloadFrame = (value: unknown) => {
      const json = JSON.stringify(value);
      return `${json.length}\n${json}`;
    };
    const text = payloadFrame([[1, ['noop']]]) + payloadFrame([[2, ['café ☕ 😀']]]);
    for (const size of [1, 3, 64]) {
      const parser = new LengthFrameParser('payload');
      const out: unknown[] = [];
      for (let i = 0; i < text.length; i += size) out.push(...parser.push(text.slice(i, i + size)));
      expect(out).toEqual([[[1, ['noop']]], [[2, ['café ☕ 😀']]]]);
    }
  });

  it('finds the next frame after a miscounted one instead of stalling', () => {
    // A WebChannel frame read with the newline-counting convention loses its
    // last character; the reader must skip the leftover and keep going.
    const json = JSON.stringify([[1, ['first']]]);
    const next = JSON.stringify([[2, ['second']]]);
    const parser = new LengthFrameParser('newline');
    const out = parser.push(`${json.length}\n${json}${next.length + 1}\n${next}`);
    expect(out.filter((v) => v !== null)).toEqual([[[2, ['second']]]]);
    // Later frames still parse.
    expect(parser.push(frame(['third']))).toEqual([['third']]);
  });

  it('keeps trailing digits that may start the next length line', () => {
    const parser = new LengthFrameParser('payload');
    const json = JSON.stringify(['ok']);
    expect(parser.push(`garbage]${String(json.length).slice(0, 1)}`).filter((v) => v !== null)).toEqual([]);
    expect(parser.push(`${String(json.length).slice(1)}\n${json}`)).toEqual([['ok']]);
  });

  it('skips an unreadable frame but still parses the next', () => {
    const bad = `${'{no}'.length + 1}\n{no}`;
    expect(feed(bad + frame([1]), 4)).toEqual([null, [1]]);
  });

  it('skips a length past the frame bound and still parses the next frame', () => {
    // The desktop Gemini reader drops a frame longer than 8 MiB and keeps
    // going. Without that bound a corrupt length holds the rest of the stream.
    const next = JSON.stringify([1, 2]);
    const oversized = 8 * 1024 * 1024 + 1;
    for (const count of ['payload', 'newline'] as const) {
      const parser = new LengthFrameParser(count);
      const lengthLine = count === 'payload' ? `${next.length}\n` : `${next.length + 1}\n`;
      const out = parser.push(`${oversized}\n${'x'.repeat(20)}${lengthLine}${next}`);
      expect(out.filter((v) => v !== null), count).toEqual([[1, 2]]);
    }
  });

  it('reassembles frames split at every offset, including inside the digits, under both counts', () => {
    const values = [['wrb.fr', null, '[]'], { candidates: [] }, [['noop']]];
    const counts: Array<['newline' | 'payload', (json: string) => string]> = [
      ['newline', (json) => `${json.length + 1}\n${json}`],
      ['payload', (json) => `${json.length}\n${json}`],
    ];
    for (const [count, framed] of counts) {
      const body = `)]}'\n${values.map((v) => framed(JSON.stringify(v))).join('')}`;
      for (let chunkSize = 1; chunkSize <= body.length; chunkSize += 1) {
        const parser = new LengthFrameParser(count);
        const out: unknown[] = [];
        for (let i = 0; i < body.length; i += chunkSize) out.push(...parser.push(body.slice(i, i + chunkSize)));
        out.push(...parser.flush());
        expect(out, `${count} / chunk size ${chunkSize}`).toEqual(values);
      }
    }
  });

  it('keeps astral and CJK text from shifting the next frame at every chunk size', () => {
    // Each is longer in UTF-8 bytes than in UTF-16 code units.
    const astral = { text: '😀🚀 ok' };
    const cjk = { text: '日本語のテキスト' };
    const body = `)]}'\n${frame(astral)}${frame(cjk)}${frame([1])}`;
    for (let chunkSize = 1; chunkSize <= body.length; chunkSize += 1) {
      expect(feed(body, chunkSize), `chunk size ${chunkSize}`).toEqual([astral, cjk, [1]]);
    }
  });

  it('skips the blank lines between the prefix and the first frame', () => {
    expect(feed(`)]}'\n\n\n${frame([1])}`, 2)).toEqual([[1]]);
  });
});
