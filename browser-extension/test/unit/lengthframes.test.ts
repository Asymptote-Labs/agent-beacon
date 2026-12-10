import { describe, it, expect } from 'vitest';
import { LengthFrameParser, parseLengthFrames } from '../../src/adapters/lengthframes.js';

const PREFIX = ")]}'";

/** A frame whose length counts only the JSON payload (the common reading). */
const frame = (payload: string): string => `${payload.length}\n${payload}`;
/** A frame whose length also counts the separator newline. */
const frameCountingNewline = (payload: string): string => `${payload.length + 1}\n${payload}`;

function feed(body: string, chunkSize: number): { payloads: string[]; desynced: boolean } {
  const parser = new LengthFrameParser();
  const payloads: string[] = [];
  for (let i = 0; i < body.length; i += chunkSize) {
    payloads.push(...parser.push(body.slice(i, i + chunkSize)));
  }
  payloads.push(...parser.flush());
  return { payloads, desynced: parser.desynced };
}

describe('lengthframes', () => {
  it('reads the frames that follow the anti-XSSI prefix', () => {
    const body = `${PREFIX}\n${frame('[1]')}${frame('[2]')}`;
    expect(parseLengthFrames(body)).toEqual(['[1]', '[2]']);
  });

  it('skips the blank line Google puts between the prefix and the first frame', () => {
    const body = `${PREFIX}\n\n${frame('[1]')}`;
    expect(parseLengthFrames(body)).toEqual(['[1]']);
  });

  it('parses a body with no prefix at all', () => {
    expect(parseLengthFrames(frame('{"a":1}'))).toEqual(['{"a":1}']);
  });

  it('reads several frames delivered in one chunk', () => {
    const body = `${PREFIX}\n${frame('[1]')}${frame('[2]')}${frame('[3]')}`;
    expect(feed(body, body.length).payloads).toEqual(['[1]', '[2]', '[3]']);
  });

  it('reassembles frames split at every offset, including inside the digits', () => {
    const payloads = ['["wrb.fr",null,"[]"]', '{"candidates":[]}', '[["noop"]]'];
    const body = `${PREFIX}\n${payloads.map(frame).join('')}`;
    for (let chunkSize = 1; chunkSize <= body.length; chunkSize += 1) {
      const result = feed(body, chunkSize);
      expect(result.payloads, `chunk size ${chunkSize}`).toEqual(payloads);
      expect(result.desynced, `chunk size ${chunkSize}`).toBe(false);
    }
  });

  it('counts UTF-16 code units, not bytes, so astral characters do not shift the next frame', () => {
    // Each of these is longer in UTF-8 bytes than in UTF-16 code units.
    const astral = '{"text":"😀🚀 ok"}';
    const cjk = '{"text":"日本語のテキスト"}';
    expect(astral.length).toBeLessThan(Buffer.byteLength(astral, 'utf8'));
    expect(cjk.length).toBeLessThan(Buffer.byteLength(cjk, 'utf8'));
    const body = `${PREFIX}\n${frame(astral)}${frame(cjk)}${frame('[1]')}`;
    for (let chunkSize = 1; chunkSize <= body.length; chunkSize += 1) {
      expect(feed(body, chunkSize).payloads, `chunk size ${chunkSize}`).toEqual([astral, cjk, '[1]']);
    }
  });

  it('accepts a length that also counts the separator newline, and keeps the next frame aligned', () => {
    const body = `${PREFIX}\n${frameCountingNewline('[1]')}${frameCountingNewline('[2,3]')}${frame('[4]')}`;
    expect(parseLengthFrames(body)).toEqual(['[1]', '[2,3]', '[4]']);
    for (let chunkSize = 1; chunkSize <= body.length; chunkSize += 1) {
      expect(feed(body, chunkSize).payloads, `chunk size ${chunkSize}`).toEqual(['[1]', '[2,3]', '[4]']);
    }
  });

  it('drops a truncated trailing frame without throwing', () => {
    const body = `${PREFIX}\n${frame('[1]')}12\n[2,`;
    const result = feed(body, 3);
    expect(result.payloads).toEqual(['[1]']);
    expect(result.desynced).toBe(false);
  });

  it('reports desync on a header that is not a length, keeping the frames before it', () => {
    const body = `${PREFIX}\n${frame('[1]')}not-a-length\n[2]`;
    const parser = new LengthFrameParser();
    const payloads = parser.push(body);
    expect(payloads).toEqual(['[1]']);
    expect(parser.desynced).toBe(true);
    // Nothing after the bad frame is reported.
    expect(parser.push(frame('[3]'))).toEqual([]);
    expect(parser.flush()).toEqual([]);
  });
  it('reports desync on a one-line reply that is not framed, rather than an empty stream', () => {
    for (const body of ['{"error":"unavailable"}', `${PREFIX}{"error":1}`, `${PREFIX}\nnot framed`]) {
      for (let chunkSize = 1; chunkSize <= body.length; chunkSize += 1) {
        const result = feed(body, chunkSize);
        expect(result.payloads, `${body} / chunk size ${chunkSize}`).toEqual([]);
        expect(result.desynced, `${body} / chunk size ${chunkSize}`).toBe(true);
      }
    }
  });

  it('treats digits cut off at the end of the stream as a truncated header, not a desync', () => {
    const result = feed(`${PREFIX}\n${frame('[1]')}12`, 2);
    expect(result.payloads).toEqual(['[1]']);
    expect(result.desynced).toBe(false);
  });

  it('reads a bare-number frame under either reading, split at every offset', () => {
    const cases: Array<[string, string[]]> = [
      [`${PREFIX}\n${frame('123')}${frame('[4]')}`, ['123', '[4]']],
      [`${PREFIX}\n${frame('[4]')}${frame('123')}`, ['[4]', '123']],
      [`${PREFIX}\n${frameCountingNewline('123')}${frame('[45]')}`, ['123', '[45]']],
      [`${PREFIX}\n${frameCountingNewline('123')}${frameCountingNewline('[45]')}`, ['123', '[45]']],
      [`${PREFIX}\n${frameCountingNewline('[4]')}${frameCountingNewline('42')}`, ['[4]', '42']],
    ];
    for (const [body, expected] of cases) {
      for (let chunkSize = 1; chunkSize <= body.length; chunkSize += 1) {
        const result = feed(body, chunkSize);
        expect(result.payloads, `${JSON.stringify(body)} / chunk size ${chunkSize}`).toEqual(expected);
        expect(result.desynced, `${JSON.stringify(body)} / chunk size ${chunkSize}`).toBe(false);
      }
    }
  });
});
