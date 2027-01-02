# chat.deepseek.com fixtures

Synthetic, not live captures. DeepSeek's web protocol is private, so these files follow the
documented `/api/v0/chat/completion` SSE patch shapes with sanitized ids and text. Replace them
with recordings from `tools/record-fixtures.ts` (`npm run record:fixtures -- --site deepseek`)
when live captures are available.

| fixture | covers |
| --- | --- |
| `simple-turn.sse` | standard completion with `ready`, response snapshot, fragment append, shorthand deltas, `BATCH` status `FINISHED`, and `close` |
| `followup-turn.sse` | second turn in the same chat session with a new `response_message_id` |
| `thinking-turn.sse` | DeepThink turn with a `THINK` fragment and `SEARCH` fragment separate from the `RESPONSE` answer |
| `aborted.sse` | stream cut off mid-response without `FINISHED` or `close` |
| `error.sse` | `event: error` / JSON error envelope with no answer body |
| `multi-byte.sse` | reply containing multi-byte UTF-8 characters (CJK and accented Latin) split across chunks |
