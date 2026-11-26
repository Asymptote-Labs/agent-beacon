// Reassembles the fixture streams sdk_streams.py wrote with the official TypeScript SDKs, offline,
// and adds their readings to its results (ts_sdk, ts_sdk_error):
//
//   - Anthropic: client.messages.stream(...).finalMessage() (MessageStream)
//   - OpenAI Chat: client.chat.completions.stream(...).finalChatCompletion() (ChatCompletionStream)
//   - OpenAI Responses: client.responses.stream(...).finalResponse() (ResponseStream)
//
//   mkdir -p /tmp/sdkts && (cd /tmp/sdkts && npm install openai @anthropic-ai/sdk)
//   NODE_PATH=/tmp/sdkts/node_modules node scripts/differential/sdk_streams.mjs scripts/differential/out
import { createRequire } from "node:module";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const require = createRequire(join(process.env.NODE_PATH ?? ".", "x.js"));
const Anthropic = require("@anthropic-ai/sdk").default ?? require("@anthropic-ai/sdk");
const OpenAI = require("openai").default ?? require("openai");

const out = process.argv[2] ?? "out";
const results = JSON.parse(readFileSync(join(out, "sdk.json"), "utf8"));

const fetchBody = (body) => async () =>
  new Response(body, { status: 200, headers: { "content-type": "text/event-stream" } });

async function readAnthropic(body) {
  const c = new Anthropic({ apiKey: "test", baseURL: "http://sdk.test", fetch: fetchBody(body), maxRetries: 0 });
  const m = await c.messages.stream({ model: "claude-x", max_tokens: 10, messages: [{ role: "user", content: "hi" }] }).finalMessage();
  const texts = [], calls = [];
  for (const b of m.content) {
    if (b.type === "text") texts.push(b.text);
    else if (b.type === "thinking") texts.push(b.thinking);
    else if (b.type === "tool_use") calls.push({ id: b.id, name: b.name, arguments: JSON.stringify(b.input) });
  }
  return { texts, calls };
}

async function readChat(body) {
  const c = new OpenAI({ apiKey: "test", baseURL: "http://sdk.test/v1", fetch: fetchBody(body), maxRetries: 0 });
  const comp = await c.chat.completions.stream({ model: "gpt-x", messages: [{ role: "user", content: "hi" }] }).finalChatCompletion();
  const texts = [], calls = [];
  for (const ch of comp.choices) {
    // A delta whose content is a list of parts is joined as "[object Object]": no text.
    if (ch.message.content && ch.message.content !== "[object Object]") texts.push(ch.message.content);
    for (const tc of ch.message.tool_calls ?? []) calls.push({ id: tc.id, name: tc.function.name, arguments: tc.function.arguments });
  }
  return { texts, calls };
}

async function readResponses(body) {
  const c = new OpenAI({ apiKey: "test", baseURL: "http://sdk.test/v1", fetch: fetchBody(body), maxRetries: 0 });
  const r = await c.responses.stream({ model: "gpt-x", input: "hi" }).finalResponse();
  const texts = [], calls = [];
  for (const it of r.output ?? []) {
    if (it.type === "message") for (const p of it.content ?? []) { if (p.text) texts.push(p.text); }
    else if (it.type === "function_call") calls.push({ id: it.call_id, name: it.name, arguments: it.arguments });
  }
  return { texts, calls };
}

const readers = { "anthropic.messages": readAnthropic, "openai.chat": readChat, "openai.responses": readResponses };
for (const r of results) {
  const body = readFileSync(join(out, "streams", `${r.name}.sse`), "utf8");
  try {
    r.ts_sdk = await readers[r.protocol](body);
  } catch (e) {
    r.ts_sdk_error = `${e?.constructor?.name}: ${e?.message}`.slice(0, 200);
  }
}
writeFileSync(join(out, "sdk.json"), JSON.stringify(results, null, 1) + "\n");
console.log(`${results.length} fixtures read with the TypeScript SDKs -> ${join(out, "sdk.json")}`);
