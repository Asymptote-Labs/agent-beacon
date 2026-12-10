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
});
