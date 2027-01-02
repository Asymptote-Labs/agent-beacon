# chat.mistral.ai fixtures

Synthetic, not live captures. Le Chat's web protocol is private and the `/api/chat` stream format
was derived from documented open-source clients (see `src/adapters/mistral.ts`), so these files
follow the channel-prefixed JSON patch framing (`<id>:<json>\n`) with sanitized ids and text.
Replace them with live recordings from `tools/record-fixtures.ts` when an account capture is
available.

| fixture | covers |
| --- | --- |
| `simple-turn.sse` | `/api/chat` reply with role replace, `/contentChunks` replace, text appends, and `generationStatus: "success"` |
| `followup-turn.sse` | second turn in the same `chatId` with a distinct assistant `messageId` |
| `aborted.sse` | stream cut off mid-reply before `generationStatus: "success"` |
| `error.sse` | stream ending with `generationStatus: "failed"` and an error frame |
| `multi-byte.sse` | reply containing multi-byte UTF-8 text (accented French, CJK, emoji) split across appends |
