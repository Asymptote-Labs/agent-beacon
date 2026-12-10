# gemini.google.com fixtures

Synthetic, not live captures. Gemini's web protocol is private and both transports were
reverse-engineered from open-source clients (see the adapter header), so these files follow the
documented frame shapes with sanitized ids and text. Replace them with recordings from
`tools/record-fixtures.ts` when live StreamGenerate and processSession captures are available.

| fixture | covers |
| --- | --- |
| `simple-turn.sse` | StreamGenerate, two cumulative snapshots and a completed candidate |
| `thinking-turn.sse` | StreamGenerate with a `cand[37]` thought separate from the answer |
| `aborted.sse` | StreamGenerate cut off with a partial answer |
| `error.sse` | a `wrb.fr` error row and no body |
| `multi-byte.sse` | a reply whose UTF-16 length differs from its UTF-8 byte length |
| `process-session-two-replies.sse` | a processSession downlink carrying two `response_committed` replies |

Length markers count UTF-16 code units, matching JavaScript `String.length`. The StreamGenerate
fixtures count the newline after the digits as well; `process-session-two-replies.sse` counts the JSON
only, as Closure's WebChannel does (see `src/adapters/lengthframes.ts`).
