# aistudio.google.com fixtures

Synthetic, not live captures: AI Studio needs a signed-in Google account, and none was available
when the adapter was written. The frames follow the layout these independent open-source clients
read, with made-up text and tokens:

| Source | What it confirms |
|---|---|
| [ai-context-monitor `aistudio-network.test.js`](https://github.com/shtakan/ai-context-monitor/blob/HEAD/tests/adapters/aistudio-network.test.js) | Its fixtures were built from an October 2026 capture: the endpoint, model, contents, thought flag and usage order |
| [AIStudio2API `protocol.md`](https://github.com/Big-Sh0t114/AIStudio2API/blob/HEAD/docs/protocol.md) | Frame, candidate, finish and usage indexes, interleaved generations, elided slots, trailing status |
| [aistudio-api-oneclick `WIRE_SPECIFICATION.md`](https://github.com/sitingge/aistudio-api-oneclick/blob/HEAD/docs/WIRE_SPECIFICATION.md) | Request, frame and usage indexes, finish codes |
| [Clade `aistudio_wire.rs`](https://github.com/Xanerix/Clade/blob/HEAD/src-tauri/src/aistudio_wire.rs) | Frame and usage indexes, elided slots |

They agree on every index the adapter reads except the thought flag, where it accepts all the
reported variants, and the frame layout: the first source, built from the capture, shows a frame
as `[content, null, usage, null, id]`, with the content at frame[0] and no finish code, where the
others put a candidate list there. The adapter reads both, telling them apart by the role string
at frame[0][1]; with no finish code, a turn counts as complete when the response document closes.

| Fixture | Covers |
|---|---|
| `simple-turn.sse` | A thought, an answer in two frames, a thought signature, cached and thought tokens, elided slots |
| `followup-turn.sse` | A second turn whose last frame has no parts |
| `shallow-turn.sse` | The first source's layout: content at frame[0], no candidate or finish code |
| `multi-byte.sse` | CJK, emoji, and brackets, commas and escapes inside a string |
| `aborted.sse` | A stream cut off inside a frame |
| `error.sse` | A status and no frames |

Replace them with sanitized recordings when a signed-in account is available:

```sh
npm run record:fixtures -- --site aistudio --name real-simple-turn
```
