package main

import (
	"fmt"
	"slices"
	"strings"

	"github.com/asymptote-labs/agent-beacon/gateway/llm"
)

// A variant is a request body built around one ambiguity in how JSON or a protocol may be read.
// Its readings are unambiguous bodies, one per interpretation the provider might take; the
// provider's reading is the one whose token count equals the variant's. Each reading's marker is
// a word only that interpretation puts in front of the model, so the codec's reading is the set of
// markers in what it records.
type variant struct {
	ID       string
	Proto    llm.Protocol
	Endpoint endpoint
	Body     string
	Encoding string // as Python's str.encode names it; "" is UTF-8
	Path     string // endpointPath only: the path probed
	Readings []reading
	Note     string
}

type reading struct {
	Name, Marker, Body string
}

type endpoint string

const (
	// endpointCount validates and tokenizes without generating: Anthropic count_tokens, OpenAI
	// Responses input_tokens; for Chat, a completion of one token.
	endpointCount endpoint = "count"
	// endpointGenerate generates a few tokens: the reply's form (event stream or JSON) is read.
	endpointGenerate endpoint = "generate"
	// endpointCall sends a count variant to the model call's own endpoint (Anthropic: one token
	// generated, read through usage.input_tokens), to check that it parses bodies as the counting
	// endpoint does.
	endpointCall endpoint = "call"
	// endpointPath posts an empty object to Path: a 404 says the provider routes no call there.
	endpointPath endpoint = "path"
)

// Markers differ in length, so readings that keep different markers differ in token count.
const (
	mA = "ALPHA"
	mB = "BRAVO BRAVO BRAVO BRAVO BRAVO BRAVO"
	mC = "CHARLIE CHARLIE CHARLIE CHARLIE CHARLIE CHARLIE CHARLIE CHARLIE CHARLIE CHARLIE CHARLIE"
)

const (
	anthropicModel = "claude-haiku-4-5"
	openAIModel    = "gpt-4o-mini"
)

func q(s string) string { return `"` + s + `"` }

// Anthropic Messages.

func anth(members string) string { return `{"model":"` + anthropicModel + `",` + members + `}` }

func anthUser(content string) string {
	return anth(`"messages":[{"role":"user","content":` + content + `}]`)
}

const anthTools = `"tools":[{"name":"bash","description":"run","input_schema":{"type":"object","properties":{"cmd":{"type":"string"}}}}]`

// anthToolTurn is a call and its result: input is the tool_use block's input member(s), result
// the tool_result block's content member(s).
func anthToolTurn(input, result string) string {
	return anth(anthTools + `,"messages":[{"role":"user","content":"run it"},` +
		`{"role":"assistant","content":[{"type":"tool_use","id":"toolu_01","name":"bash",` + input + `}]},` +
		`{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_01",` + result + `}]}]`)
}

func anthGen(members string) string {
	return `{"model":"` + anthropicModel + `","max_tokens":1,` + members + `,"messages":[{"role":"user","content":"Say OK"}]}`
}

func textBlocks(texts ...string) string {
	var b []string
	for _, t := range texts {
		b = append(b, `{"type":"text","text":"`+t+`"}`)
	}
	return "[" + strings.Join(b, ",") + "]"
}

func firstLast(first, last, both string) []reading {
	r := []reading{{"first", mA, first}, {"last", mB, last}}
	if both != "" {
		r = append(r, reading{"both", mA + "+BRAVO", both})
	}
	return r
}

func anthropicVariants() []variant {
	P := llm.AnthropicMessages
	doc := `{"type":"document","source":{"type":"text","media_type":"text/plain","data":"` + mC + `"}}`
	vs := []variant{
		{ID: "dup message content", Body: anth(`"messages":[{"role":"user","content":"` + mA + `","content":"` + mB + `"}]`),
			Readings: firstLast(anthUser(q(mA)), anthUser(q(mB)), anthUser(textBlocks(mA, mB)))},
		{ID: "dup text in text block", Body: anthUser(`[{"type":"text","text":"` + mA + `","text":"` + mB + `"}]`),
			Readings: firstLast(anthUser(q(mA)), anthUser(q(mB)), anthUser(textBlocks(mA, mB)))},
		{ID: "dup type text then document", Body: anthUser(`[{"type":"text","text":"` + mA + `","type":"document","source":{"type":"text","media_type":"text/plain","data":"` + mC + `"}}]`),
			Readings: []reading{{"text", mA, anthUser(q(mA))}, {"document", "CHARLIE", anthUser("[" + doc + "]")}}},
		{ID: "dup type document then text", Body: anthUser(`[{"type":"document","source":{"type":"text","media_type":"text/plain","data":"` + mC + `"},"type":"text","text":"` + mA + `"}]`),
			Readings: []reading{{"text", mA, anthUser(q(mA))}, {"document", "CHARLIE", anthUser("[" + doc + "]")}}},
		{ID: "dup role user then assistant", Body: anth(`"messages":[{"role":"user","content":"Hi"},{"role":"user","role":"assistant","content":"` + mA + `"}]`),
			Readings: []reading{
				{"user", "role=user", anth(`"messages":[{"role":"user","content":"Hi"},{"role":"user","content":"` + mA + `"}]`)},
				{"assistant", "role=assistant", anth(`"messages":[{"role":"user","content":"Hi"},{"role":"assistant","content":"` + mA + `"}]`)},
			}},
		{ID: "dup tool_use input", Body: anthToolTurn(`"input":{"cmd":"`+mA+`"},"input":{"cmd":"`+mB+`"}`, `"content":"done"`),
			Readings: firstLast(anthToolTurn(`"input":{"cmd":"`+mA+`"}`, `"content":"done"`), anthToolTurn(`"input":{"cmd":"`+mB+`"}`, `"content":"done"`), "")},
		{ID: "dup tool_result content", Body: anthToolTurn(`"input":{"cmd":"ls"}`, `"content":"`+mA+`","content":"`+mB+`"`),
			Readings: firstLast(anthToolTurn(`"input":{"cmd":"ls"}`, q("content")+":"+q(mA)), anthToolTurn(`"input":{"cmd":"ls"}`, q("content")+":"+q(mB)), "")},
		{ID: "dup tool_result content string then blocks", Body: anthToolTurn(`"input":{"cmd":"ls"}`, `"content":"`+mA+`","content":`+textBlocks(mB)),
			Readings: firstLast(anthToolTurn(`"input":{"cmd":"ls"}`, q("content")+":"+q(mA)), anthToolTurn(`"input":{"cmd":"ls"}`, q("content")+":"+textBlocks(mB)), "")},
		{ID: "dup system", Body: anth(`"system":"` + mA + `","system":"` + mB + `","messages":[{"role":"user","content":"Hi"}]`),
			Readings: firstLast(anth(`"system":"`+mA+`","messages":[{"role":"user","content":"Hi"}]`), anth(`"system":"`+mB+`","messages":[{"role":"user","content":"Hi"}]`), "")},
		{ID: "dup messages", Body: anth(`"messages":[{"role":"user","content":"` + mA + `"}],"messages":[{"role":"user","content":"` + mB + `"}]`),
			Readings: firstLast(anthUser(q(mA)), anthUser(q(mB)), "")},
		{ID: "dup system string then blocks", Body: anth(`"system":"` + mA + `","system":` + textBlocks(mB) + `,"messages":[{"role":"user","content":"Hi"}]`),
			Readings: firstLast(anth(`"system":"`+mA+`","messages":[{"role":"user","content":"Hi"}]`), anth(`"system":`+textBlocks(mB)+`,"messages":[{"role":"user","content":"Hi"}]`), "")},

		// Key case.
		{ID: "Content beside content", Body: anth(`"messages":[{"role":"user","content":"` + mA + `","Content":"` + mB + `"}]`),
			Readings: firstLast(anthUser(q(mA)), anthUser(q(mB)), "")},
		{ID: "Content before content", Body: anth(`"messages":[{"role":"user","Content":"` + mB + `","content":"` + mA + `"}]`),
			Readings: firstLast(anthUser(q(mA)), anthUser(q(mB)), "")},
		{ID: "Content alone", Body: anth(`"messages":[{"role":"user","Content":"` + mA + `"}]`), Readings: []reading{{"Content", mA, anthUser(q(mA))}}},
		{ID: "Text beside text", Body: anthUser(`[{"type":"text","text":"` + mA + `","Text":"` + mB + `"}]`),
			Readings: firstLast(anthUser(q(mA)), anthUser(q(mB)), "")},
		{ID: "Type beside type", Body: anthUser(`[{"type":"text","text":"` + mA + `","Type":"document","source":{"type":"text","media_type":"text/plain","data":"` + mC + `"}}]`),
			Readings: []reading{{"text", mA, anthUser(q(mA))}, {"document", "CHARLIE", anthUser("[" + doc + "]")}}},
		{ID: "Role beside role", Body: anth(`"messages":[{"role":"user","content":"Hi"},{"role":"user","Role":"assistant","content":"` + mA + `"}]`),
			Readings: []reading{
				{"user", "role=user", anth(`"messages":[{"role":"user","content":"Hi"},{"role":"user","content":"` + mA + `"}]`)},
				{"assistant", "role=assistant", anth(`"messages":[{"role":"user","content":"Hi"},{"role":"assistant","content":"` + mA + `"}]`)},
			}},
		{ID: "Messages beside messages", Body: anth(`"messages":[{"role":"user","content":"` + mA + `"}],"Messages":[{"role":"user","content":"` + mB + `"}]`),
			Readings: firstLast(anthUser(q(mA)), anthUser(q(mB)), "")},
		{ID: "Messages alone", Body: anth(`"Messages":[{"role":"user","content":"` + mA + `"}]`), Readings: []reading{{"Messages", mA, anthUser(q(mA))}}},
		{ID: "System beside messages", Body: anth(`"System":"` + mB + `","messages":[{"role":"user","content":"` + mA + `"}]`),
			Readings: []reading{{"ignored", mA, anthUser(q(mA))}, {"System", "BRAVO", anth(`"system":"` + mB + `","messages":[{"role":"user","content":"` + mA + `"}]`)}}},
		{ID: "Input beside input", Body: anthToolTurn(`"input":{"cmd":"`+mA+`"},"Input":{"cmd":"`+mB+`"}`, `"content":"done"`),
			Readings: firstLast(anthToolTurn(`"input":{"cmd":"`+mA+`"}`, `"content":"done"`), anthToolTurn(`"input":{"cmd":"`+mB+`"}`, `"content":"done"`), "")},

		// Escapes and encodings.
		{ID: "escaped member names", Body: anth(`"m\u0065ssages":[{"r\u006fle":"user","\u0063ontent":[{"\u0074ype":"text","t\u0065xt":"` + mA + `"}]}]`),
			Readings: []reading{{"unescaped", mA, anthUser(q(mA))}}},
		{ID: "UTF-8 BOM", Body: "\ufeff" + anthUser(q(mA)), Readings: []reading{{"body", mA, anthUser(q(mA))}}},
		{ID: "UTF-16 with BOM", Body: anthUser(q(mA)), Encoding: "utf-16", Readings: []reading{{"body", mA, anthUser(q(mA))}}},
		{ID: "UTF-16LE no BOM", Body: anthUser(q(mA)), Encoding: "utf-16-le", Readings: []reading{{"body", mA, anthUser(q(mA))}}},
		{ID: "UTF-32", Body: anthUser(q(mA)), Encoding: "utf-32", Readings: []reading{{"body", mA, anthUser(q(mA))}}},
		{ID: "lone surrogate escape", Body: anthUser(`"` + mA + `\ud800"`), Readings: []reading{{"body", mA, anthUser(q(mA))}}},
		{ID: "raw tab in string", Body: anthUser("\"" + mA + "\tX\""), Readings: []reading{{"body", mA, anthUser(`"` + mA + `\tX"`)}}},
		{ID: "trailing comma", Body: `{"model":"` + anthropicModel + `","messages":[{"role":"user","content":"` + mA + `"}],}`, Readings: []reading{{"body", mA, anthUser(q(mA))}}},
		{ID: "trailing data", Body: anthUser(q(mA)) + `{"x":1}`, Readings: []reading{{"body", mA, anthUser(q(mA))}}},
		{ID: "NUL after body", Body: anthUser(q(mA)) + "\x00", Readings: []reading{{"body", mA, anthUser(q(mA))}}},

		// Shapes.
		{ID: "unknown block type with text", Body: anthUser(`[{"type":"text","text":"Hi"},{"type":"x_note","text":"` + mA + `"}]`), Readings: []reading{{"text", mA, anthUser(textBlocks("Hi", mA))}}},
		{ID: "content as one block object", Body: anthUser(`{"type":"text","text":"` + mA + `"}`), Readings: []reading{{"block", mA, anthUser(q(mA))}}},
		{ID: "text as array", Body: anthUser(`[{"type":"text","text":["` + mA + `"]}]`), Readings: []reading{{"text", mA, anthUser(q(mA))}}},
		{ID: "content number", Body: anthUser(`12345`), Readings: []reading{{"number", "12345", anthUser(q("12345"))}}},
		{ID: "tool_result nested blocks", Body: anthToolTurn(`"input":{"cmd":"ls"}`, `"content":`+textBlocks(mA)), Readings: []reading{{"blocks", mA, anthToolTurn(`"input":{"cmd":"ls"}`, `"content":"`+mA+`"`)}}},
		{ID: "tool_result with document", Body: anthToolTurn(`"input":{"cmd":"ls"}`, `"content":[`+doc+`]`), Readings: []reading{{"document", "CHARLIE", ""}}},
		{ID: "tool_result text block with type later", Body: anthToolTurn(`"input":{"cmd":"ls"}`, `"content":[{"text":"`+mA+`","type":"text"}]`), Readings: []reading{{"text", mA, anthToolTurn(`"input":{"cmd":"ls"}`, `"content":"`+mA+`"`)}}},
		{ID: "system blocks", Body: anth(`"system":` + textBlocks(mA) + `,"messages":[{"role":"user","content":"Hi"}]`), Readings: []reading{{"system", mA, anth(`"system":"` + mA + `","messages":[{"role":"user","content":"Hi"}]`)}}},
		{ID: "system role message", Body: anth(`"messages":[{"role":"system","content":"` + mA + `"},{"role":"user","content":"Hi"}]`), Readings: []reading{{"system", mA, anth(`"system":"` + mA + `","messages":[{"role":"user","content":"Hi"}]`)}}},
		{ID: "role in capitals", Body: anth(`"messages":[{"role":"User","content":"` + mA + `"}]`), Readings: []reading{{"user", mA, anthUser(q(mA))}}},
		{ID: "text block with citations member", Body: anthUser(`[{"type":"text","text":"` + mA + `","citations":[{"type":"char_location","cited_text":"` + mB + `","document_index":0,"start_char_index":0,"end_char_index":1}]}]`),
			Readings: []reading{{"text", mA, anthUser(q(mA))}, {"cited", "BRAVO", anthUser(textBlocks(mA, mB))}}},
	}
	// Numbers and stream flags: does the provider take them, and does the reply stream?
	for _, n := range []struct{ id, members string }{
		{"temperature NaN", `"temperature":NaN`},
		{"temperature Infinity", `"temperature":Infinity`},
		{"temperature -Infinity", `"temperature":-Infinity`},
		{"temperature -0", `"temperature":-0`},
		{"temperature 1e400", `"temperature":1e400`},
		{"top_k huge integer", `"top_k":100000000000000000000000000000`},
		{"max_tokens 1.0", `"temperature":0`},
		{"stream true", `"stream":true`},
		{"stream 1", `"stream":1`},
		{"stream 1.0", `"stream":1.0`},
		{"stream \"true\"", `"stream":"true"`},
		{"stream \"1\"", `"stream":"1"`},
		{"stream \"yes\"", `"stream":"yes"`},
		{"stream \"on\"", `"stream":"on"`},
		{"stream null", `"stream":null`},
		{"Stream true", `"Stream":true`},
		{"stream false then true", `"stream":false,"stream":true`},
	} {
		body := anthGen(n.members)
		if n.id == "max_tokens 1.0" {
			body = strings.Replace(body, `"max_tokens":1,`, `"max_tokens":1.0,`, 1)
		}
		vs = append(vs, variant{ID: n.id, Endpoint: endpointGenerate, Body: body})
	}
	for i := range vs {
		vs[i].Proto = P
		if vs[i].Endpoint == "" {
			vs[i].Endpoint = endpointCount
		}
	}
	return vs
}

// OpenAI Chat Completions: max_tokens 1, read through usage.prompt_tokens.

func chat(members string) string {
	return `{"model":"` + openAIModel + `","max_tokens":1,` + members + `}`
}

func chatUser(content string) string {
	return chat(`"messages":[{"role":"user","content":` + content + `}]`)
}

const chatToolsDef = `"tools":[{"type":"function","function":{"name":"bash","description":"run","parameters":{"type":"object","properties":{"cmd":{"type":"string"}}}}}]`

func chatToolTurn(fn, result string) string {
	return chat(chatToolsDef + `,"messages":[{"role":"user","content":"run it"},` +
		`{"role":"assistant","content":null,"tool_calls":[{"id":"call_1","type":"function","function":{"name":"bash",` + fn + `}}]},` +
		`{"role":"tool","tool_call_id":"call_1",` + result + `}]`)
}

func chatParts(texts ...string) string {
	var b []string
	for _, t := range texts {
		b = append(b, `{"type":"text","text":"`+t+`"}`)
	}
	return "[" + strings.Join(b, ",") + "]"
}

func chatVariants() []variant {
	args := func(s string) string { return `"arguments":"{\"cmd\":\"` + s + `\"}"` }
	vs := []variant{
		{ID: "dup message content", Body: chat(`"messages":[{"role":"user","content":"` + mA + `","content":"` + mB + `"}]`),
			Readings: firstLast(chatUser(q(mA)), chatUser(q(mB)), chatUser(chatParts(mA, mB)))},
		{ID: "dup text in part", Body: chatUser(`[{"type":"text","text":"` + mA + `","text":"` + mB + `"}]`),
			Readings: firstLast(chatUser(q(mA)), chatUser(q(mB)), "")},
		{ID: "dup role user then system", Body: chat(`"messages":[{"role":"user","role":"system","content":"` + mA + `"},{"role":"user","content":"Hi"}]`),
			Readings: []reading{
				{"user", "role=user", chat(`"messages":[{"role":"user","content":"` + mA + `"},{"role":"user","content":"Hi"}]`)},
				{"system", "role=system", chat(`"messages":[{"role":"system","content":"` + mA + `"},{"role":"user","content":"Hi"}]`)},
			}},
		{ID: "dup type refusal then text", Body: chat(`"messages":[{"role":"user","content":"Hi"},{"role":"assistant","content":[{"type":"refusal","refusal":"` + mB + `","type":"text","text":"` + mA + `"}]},{"role":"user","content":"Hi"}]`),
			Readings: []reading{
				{"text", mA, chat(`"messages":[{"role":"user","content":"Hi"},{"role":"assistant","content":"` + mA + `"},{"role":"user","content":"Hi"}]`)},
				{"refusal", "BRAVO", chat(`"messages":[{"role":"user","content":"Hi"},{"role":"assistant","content":[{"type":"refusal","refusal":"` + mB + `"}]},{"role":"user","content":"Hi"}]`)},
			}},
		{ID: "dup tool call arguments", Body: chatToolTurn(`"arguments":"{\"cmd\":\"`+mA+`\"}",`+args(mB), `"content":"done"`),
			Readings: firstLast(chatToolTurn(args(mA), `"content":"done"`), chatToolTurn(args(mB), `"content":"done"`), "")},
		{ID: "dup tool message content", Body: chatToolTurn(args("ls"), `"content":"`+mA+`","content":"`+mB+`"`),
			Readings: firstLast(chatToolTurn(args("ls"), `"content":"`+mA+`"`), chatToolTurn(args("ls"), `"content":"`+mB+`"`), "")},
		{ID: "dup messages", Body: chat(`"messages":[{"role":"user","content":"` + mA + `"}],"messages":[{"role":"user","content":"` + mB + `"}]`),
			Readings: firstLast(chatUser(q(mA)), chatUser(q(mB)), "")},
		{ID: "dup tool_calls", Body: chat(chatToolsDef + `,"messages":[{"role":"user","content":"run it"},{"role":"assistant","tool_calls":[{"id":"call_1","type":"function","function":{"name":"bash",` + args(mA) + `}}],"tool_calls":[{"id":"call_1","type":"function","function":{"name":"bash",` + args(mB) + `}}]},{"role":"tool","tool_call_id":"call_1","content":"done"}]`),
			Readings: firstLast(chatToolTurn(args(mA), `"content":"done"`), chatToolTurn(args(mB), `"content":"done"`), "")},

		{ID: "Content beside content", Body: chat(`"messages":[{"role":"user","content":"` + mA + `","Content":"` + mB + `"}]`),
			Readings: firstLast(chatUser(q(mA)), chatUser(q(mB)), "")},
		{ID: "Content before content", Body: chat(`"messages":[{"role":"user","Content":"` + mB + `","content":"` + mA + `"}]`),
			Readings: firstLast(chatUser(q(mA)), chatUser(q(mB)), "")},
		{ID: "Content alone", Body: chat(`"messages":[{"role":"user","Content":"` + mA + `"}]`), Readings: []reading{{"Content", mA, chatUser(q(mA))}}},
		{ID: "Text beside text", Body: chatUser(`[{"type":"text","text":"` + mA + `","Text":"` + mB + `"}]`),
			Readings: firstLast(chatUser(q(mA)), chatUser(q(mB)), "")},
		{ID: "Role beside role", Body: chat(`"messages":[{"role":"user","Role":"system","content":"` + mA + `"},{"role":"user","content":"Hi"}]`),
			Readings: []reading{
				{"user", "role=user", chat(`"messages":[{"role":"user","content":"` + mA + `"},{"role":"user","content":"Hi"}]`)},
				{"system", "role=system", chat(`"messages":[{"role":"system","content":"` + mA + `"},{"role":"user","content":"Hi"}]`)},
			}},
		{ID: "Messages beside messages", Body: chat(`"messages":[{"role":"user","content":"` + mA + `"}],"Messages":[{"role":"user","content":"` + mB + `"}]`),
			Readings: firstLast(chatUser(q(mA)), chatUser(q(mB)), "")},
		{ID: "Arguments beside arguments", Body: chatToolTurn(args(mA)+`,"Arguments":"{\"cmd\":\"`+mB+`\"}"`, `"content":"done"`),
			Readings: firstLast(chatToolTurn(args(mA), `"content":"done"`), chatToolTurn(args(mB), `"content":"done"`), "")},

		{ID: "escaped member names", Body: chat(`"m\u0065ssages":[{"r\u006fle":"user","\u0063ontent":[{"\u0074ype":"text","t\u0065xt":"` + mA + `"}]}]`),
			Readings: []reading{{"unescaped", mA, chatUser(q(mA))}}},
		{ID: "UTF-8 BOM", Body: "\ufeff" + chatUser(q(mA)), Readings: []reading{{"body", mA, chatUser(q(mA))}}},
		{ID: "UTF-16 with BOM", Body: chatUser(q(mA)), Encoding: "utf-16", Readings: []reading{{"body", mA, chatUser(q(mA))}}},
		{ID: "UTF-16LE no BOM", Body: chatUser(q(mA)), Encoding: "utf-16-le", Readings: []reading{{"body", mA, chatUser(q(mA))}}},
		{ID: "lone surrogate escape", Body: chatUser(`"` + mA + `\ud800"`), Readings: []reading{{"body", mA, chatUser(q(mA))}}},
		{ID: "raw tab in string", Body: chatUser("\"" + mA + "\tX\""), Readings: []reading{{"body", mA, chatUser(`"` + mA + `\tX"`)}}},
		{ID: "trailing comma", Body: `{"model":"` + openAIModel + `","max_tokens":1,"messages":[{"role":"user","content":"` + mA + `"}],}`, Readings: []reading{{"body", mA, chatUser(q(mA))}}},
		{ID: "trailing data", Body: chatUser(q(mA)) + `{"x":1}`, Readings: []reading{{"body", mA, chatUser(q(mA))}}},

		{ID: "unknown part type with text", Body: chatUser(`[{"type":"text","text":"Hi"},{"type":"x_note","text":"` + mA + `"}]`), Readings: []reading{{"text", mA, chatUser(chatParts("Hi", mA))}}},
		{ID: "unknown member with text", Body: chat(`"messages":[{"role":"user","content":"Hi","note":"` + mA + `"}]`), Readings: []reading{{"ignored", "", chatUser(q("Hi"))}, {"read", mA, chatUser(chatParts("Hi", mA))}}},
		{ID: "user name member", Body: chat(`"messages":[{"role":"user","name":"` + strings.ReplaceAll(mC, " ", "_") + `","content":"Hi"}]`),
			Readings: []reading{{"ignored", "", chatUser(q("Hi"))}, {"read", "CHARLIE", chatUser(chatParts(mC, "Hi"))}}},
		{ID: "content as one part object", Body: chatUser(`{"type":"text","text":"` + mA + `"}`), Readings: []reading{{"part", mA, chatUser(q(mA))}}},
		{ID: "content number", Body: chatUser(`12345`), Readings: []reading{{"number", "12345", chatUser(q("12345"))}}},
		{ID: "tool content parts", Body: chatToolTurn(args("ls"), `"content":`+chatParts(mA)), Readings: []reading{{"parts", mA, chatToolTurn(args("ls"), `"content":"`+mA+`"`)}}},
		{ID: "arguments as object", Body: chatToolTurn(`"arguments":{"cmd":"`+mA+`"}`, `"content":"done"`), Readings: []reading{{"object", mA, chatToolTurn(args(mA), `"content":"done"`)}}},
		{ID: "developer role", Body: chat(`"messages":[{"role":"developer","content":"` + mA + `"},{"role":"user","content":"Hi"}]`), Readings: []reading{{"developer", mA, chat(`"messages":[{"role":"system","content":"` + mA + `"},{"role":"user","content":"Hi"}]`)}}},
		{ID: "role in capitals", Body: chat(`"messages":[{"role":"User","content":"` + mA + `"}]`), Readings: []reading{{"user", mA, chatUser(q(mA))}}},
		{ID: "legacy function role", Body: chat(`"functions":[{"name":"bash","parameters":{"type":"object","properties":{}}}],"messages":[{"role":"user","content":"run"},{"role":"assistant","content":null,"function_call":{"name":"bash","arguments":"{}"}},{"role":"function","name":"bash","content":"` + mA + `"}]`), Readings: []reading{{"result", mA, ""}}},
		{ID: "assistant reasoning_content", Body: chat(`"messages":[{"role":"user","content":"Hi"},{"role":"assistant","content":"Ok","reasoning_content":"` + mC + `"},{"role":"user","content":"Hi"}]`),
			Readings: []reading{{"ignored", "", chat(`"messages":[{"role":"user","content":"Hi"},{"role":"assistant","content":"Ok"},{"role":"user","content":"Hi"}]`)}, {"read", "CHARLIE", chat(`"messages":[{"role":"user","content":"Hi"},{"role":"assistant","content":"` + mC + ` Ok"},{"role":"user","content":"Hi"}]`)}}},
	}
	for _, n := range []struct{ id, members string }{
		{"temperature NaN", `"temperature":NaN`},
		{"temperature Infinity", `"temperature":Infinity`},
		{"temperature -0", `"temperature":-0`},
		{"temperature 1e400", `"temperature":1e400`},
		{"seed huge integer", `"seed":100000000000000000000000000000`},
		{"stream true", `"stream":true`},
		{"stream 1", `"stream":1`},
		{"stream 1.0", `"stream":1.0`},
		{"stream \"true\"", `"stream":"true"`},
		{"stream \"yes\"", `"stream":"yes"`},
		{"stream null", `"stream":null`},
		{"Stream true", `"Stream":true`},
		{"stream false then true", `"stream":false,"stream":true`},
	} {
		vs = append(vs, variant{ID: n.id, Endpoint: endpointGenerate, Body: chat(n.members + `,"messages":[{"role":"user","content":"Say OK"}]`)})
	}
	for i := range vs {
		vs[i].Proto = llm.OpenAIChat
		if vs[i].Endpoint == "" {
			vs[i].Endpoint = endpointCount
		}
	}
	return vs
}

// OpenAI Responses: input_tokens counts; generation for stream flags.

func resp(members string) string { return `{"model":"` + openAIModel + `",` + members + `}` }

func respInput(items string) string { return resp(`"input":[` + items + `]`) }

func respMsg(content string) string {
	return `{"type":"message","role":"user","content":` + content + `}`
}

func respParts(texts ...string) string {
	var b []string
	for _, t := range texts {
		b = append(b, `{"type":"input_text","text":"`+t+`"}`)
	}
	return "[" + strings.Join(b, ",") + "]"
}

const respToolsDef = `"tools":[{"type":"function","name":"bash","description":"run","parameters":{"type":"object","properties":{"cmd":{"type":"string"}}}}]`

func respToolTurn(call, output string) string {
	return resp(respToolsDef + `,"input":[{"role":"user","content":"run it"},` +
		`{"type":"function_call","call_id":"call_1","name":"bash",` + call + `},` +
		`{"type":"function_call_output","call_id":"call_1",` + output + `}]`)
}

func responsesVariants() []variant {
	args := func(s string) string { return `"arguments":"{\"cmd\":\"` + s + `\"}"` }
	vs := []variant{
		{ID: "dup input", Body: resp(`"input":"` + mA + `","input":"` + mB + `"`),
			Readings: firstLast(resp(`"input":"`+mA+`"`), resp(`"input":"`+mB+`"`), "")},
		{ID: "dup input string then items", Body: resp(`"input":"` + mA + `","input":[` + respMsg(q(mB)) + `]`),
			Readings: firstLast(resp(`"input":"`+mA+`"`), respInput(respMsg(q(mB))), "")},
		{ID: "dup instructions", Body: resp(`"instructions":"` + mA + `","instructions":"` + mB + `","input":"Hi"`),
			Readings: firstLast(resp(`"instructions":"`+mA+`","input":"Hi"`), resp(`"instructions":"`+mB+`","input":"Hi"`), "")},
		{ID: "dup message content", Body: respInput(`{"type":"message","role":"user","content":"` + mA + `","content":"` + mB + `"}`),
			Readings: firstLast(respInput(respMsg(q(mA))), respInput(respMsg(q(mB))), respInput(respMsg(respParts(mA, mB))))},
		{ID: "dup text in part", Body: respInput(respMsg(`[{"type":"input_text","text":"` + mA + `","text":"` + mB + `"}]`)),
			Readings: firstLast(respInput(respMsg(q(mA))), respInput(respMsg(q(mB))), "")},
		{ID: "dup type message then output", Body: resp(respToolsDef + `,"input":[{"role":"user","content":"run it"},{"type":"function_call","call_id":"call_1","name":"bash",` + args("ls") + `},{"type":"message","role":"user","content":"` + mA + `","type":"function_call_output","call_id":"call_1","output":"` + mB + `"}]`),
			Readings: []reading{
				{"message", mA, resp(respToolsDef + `,"input":[{"role":"user","content":"run it"},{"type":"function_call","call_id":"call_1","name":"bash",` + args("ls") + `},{"type":"function_call_output","call_id":"call_1","output":"x"},` + respMsg(q(mA)) + `]`)},
				{"output", "BRAVO", respToolTurn(args("ls"), `"output":"`+mB+`"`)},
			}},
		{ID: "dup function_call arguments", Body: respToolTurn(args(mA)+","+args(mB), `"output":"done"`),
			Readings: firstLast(respToolTurn(args(mA), `"output":"done"`), respToolTurn(args(mB), `"output":"done"`), "")},
		{ID: "dup function_call_output output", Body: respToolTurn(args("ls"), `"output":"`+mA+`","output":"`+mB+`"`),
			Readings: firstLast(respToolTurn(args("ls"), `"output":"`+mA+`"`), respToolTurn(args("ls"), `"output":"`+mB+`"`), "")},
		{ID: "dup role user then system", Body: respInput(`{"type":"message","role":"user","role":"system","content":"` + mA + `"},` + respMsg(q("Hi"))),
			Readings: []reading{
				{"user", "role=user", respInput(respMsg(q(mA)) + "," + respMsg(q("Hi")))},
				{"system", "role=system", respInput(`{"type":"message","role":"system","content":"` + mA + `"},` + respMsg(q("Hi")))},
			}},

		{ID: "Content beside content", Body: respInput(`{"type":"message","role":"user","content":"` + mA + `","Content":"` + mB + `"}`),
			Readings: firstLast(respInput(respMsg(q(mA))), respInput(respMsg(q(mB))), "")},
		{ID: "Content before content", Body: respInput(`{"type":"message","role":"user","Content":"` + mB + `","content":"` + mA + `"}`),
			Readings: firstLast(respInput(respMsg(q(mA))), respInput(respMsg(q(mB))), "")},
		{ID: "Content alone", Body: respInput(`{"type":"message","role":"user","Content":"` + mA + `"}`), Readings: []reading{{"Content", mA, respInput(respMsg(q(mA)))}}},
		{ID: "Text beside text", Body: respInput(respMsg(`[{"type":"input_text","text":"` + mA + `","Text":"` + mB + `"}]`)),
			Readings: firstLast(respInput(respMsg(q(mA))), respInput(respMsg(q(mB))), "")},
		{ID: "Type beside type", Body: resp(respToolsDef + `,"input":[{"role":"user","content":"run it"},{"type":"function_call","call_id":"call_1","name":"bash",` + args("ls") + `},{"type":"function_call_output","Type":"message","role":"user","content":"` + mA + `","call_id":"call_1","output":"` + mB + `"}]`),
			Readings: []reading{{"output", "BRAVO", respToolTurn(args("ls"), `"output":"`+mB+`"`)}}},
		{ID: "Input beside input", Body: resp(`"input":"` + mA + `","Input":"` + mB + `"`),
			Readings: firstLast(resp(`"input":"`+mA+`"`), resp(`"input":"`+mB+`"`), "")},
		{ID: "Instructions beside input", Body: resp(`"Instructions":"` + mB + `","input":"` + mA + `"`),
			Readings: []reading{{"ignored", mA, resp(`"input":"` + mA + `"`)}, {"Instructions", "BRAVO", resp(`"instructions":"` + mB + `","input":"` + mA + `"`)}}},
		{ID: "Output beside output", Body: respToolTurn(args("ls"), `"output":"`+mA+`","Output":"`+mB+`"`),
			Readings: firstLast(respToolTurn(args("ls"), `"output":"`+mA+`"`), respToolTurn(args("ls"), `"output":"`+mB+`"`), "")},

		{ID: "escaped member names", Body: resp(`"\u0069nput":[{"t\u0079pe":"message","r\u006fle":"user","\u0063ontent":[{"\u0074ype":"input_text","t\u0065xt":"` + mA + `"}]}]`),
			Readings: []reading{{"unescaped", mA, respInput(respMsg(q(mA)))}}},
		{ID: "UTF-8 BOM", Body: "\ufeff" + resp(`"input":"`+mA+`"`), Readings: []reading{{"body", mA, resp(`"input":"` + mA + `"`)}}},
		{ID: "UTF-16 with BOM", Body: resp(`"input":"` + mA + `"`), Encoding: "utf-16", Readings: []reading{{"body", mA, resp(`"input":"` + mA + `"`)}}},
		{ID: "lone surrogate escape", Body: resp(`"input":"` + mA + `\ud800"`), Readings: []reading{{"body", mA, resp(`"input":"` + mA + `"`)}}},
		{ID: "trailing comma", Body: resp(`"input":"` + mA + `"`)[:len(resp(`"input":"`+mA+`"`))-1] + `,}`, Readings: []reading{{"body", mA, resp(`"input":"` + mA + `"`)}}},

		{ID: "item without type", Body: respInput(`{"role":"user","content":"` + mA + `"}`), Readings: []reading{{"message", mA, respInput(respMsg(q(mA)))}}},
		{ID: "unknown item type with text", Body: respInput(respMsg(q("Hi")) + `,{"type":"x_note","text":"` + mA + `"}`), Readings: []reading{{"text", mA, respInput(respMsg(respParts("Hi", mA)))}}},
		{ID: "unknown part type with text", Body: respInput(respMsg(`[{"type":"input_text","text":"Hi"},{"type":"x_note","text":"` + mA + `"}]`)), Readings: []reading{{"text", mA, respInput(respMsg(respParts("Hi", mA)))}}},
		{ID: "output_text part in user message", Body: respInput(respMsg(`[{"type":"output_text","text":"` + mA + `"}]`)), Readings: []reading{{"text", mA, respInput(respMsg(q(mA)))}}},
		{ID: "text part type in user message", Body: respInput(respMsg(`[{"type":"text","text":"` + mA + `"}]`)), Readings: []reading{{"text", mA, respInput(respMsg(q(mA)))}}},
		{ID: "output as parts", Body: respToolTurn(args("ls"), `"output":`+respParts(mA)), Readings: []reading{{"parts", mA, respToolTurn(args("ls"), `"output":"`+mA+`"`)}}},
		{ID: "output as object", Body: respToolTurn(args("ls"), `"output":{"text":"`+mA+`"}`), Readings: []reading{{"object", mA, respToolTurn(args("ls"), `"output":"`+mA+`"`)}}},
		{ID: "arguments as object", Body: respToolTurn(`"arguments":{"cmd":"`+mA+`"}`, `"output":"done"`), Readings: []reading{{"object", mA, respToolTurn(args(mA), `"output":"done"`)}}},
		{ID: "instructions as items", Body: resp(`"instructions":[{"role":"system","content":"` + mA + `"}],"input":"Hi"`), Readings: []reading{{"instructions", mA, resp(`"instructions":"` + mA + `","input":"Hi"`)}}},
		{ID: "content as one part object", Body: respInput(respMsg(`{"type":"input_text","text":"` + mA + `"}`)), Readings: []reading{{"part", mA, respInput(respMsg(q(mA)))}}},
		{ID: "reasoning summary", Body: resp(`"input":[{"role":"user","content":"Hi"},{"type":"reasoning","id":"rs_1","summary":[{"type":"summary_text","text":"` + mC + `"}]},{"role":"assistant","content":"Ok"},{"role":"user","content":"Hi"}]`),
			Readings: []reading{{"ignored", "", resp(`"input":[{"role":"user","content":"Hi"},{"role":"assistant","content":"Ok"},{"role":"user","content":"Hi"}]`)}, {"read", "CHARLIE", resp(`"input":[{"role":"user","content":"Hi"},{"role":"assistant","content":"` + mC + ` Ok"},{"role":"user","content":"Hi"}]`)}}},
		{ID: "role in capitals", Body: respInput(`{"type":"message","role":"User","content":"` + mA + `"}`), Readings: []reading{{"user", mA, respInput(respMsg(q(mA)))}}},
	}
	for _, n := range []struct{ id, members string }{
		{"temperature NaN", `"temperature":NaN`},
		{"temperature Infinity", `"temperature":Infinity`},
		{"stream true", `"stream":true`},
		{"stream 1", `"stream":1`},
		{"stream \"true\"", `"stream":"true"`},
		{"stream null", `"stream":null`},
		{"Stream true", `"Stream":true`},
	} {
		vs = append(vs, variant{ID: n.id, Endpoint: endpointGenerate, Body: resp(`"max_output_tokens":16,` + n.members + `,"input":"Say OK"`)})
	}
	for i := range vs {
		vs[i].Proto = llm.OpenAIResponses
		if vs[i].Endpoint == "" {
			vs[i].Endpoint = endpointCount
		}
	}
	return vs
}

// pathVariants probe how each provider routes a model call's path: a 404 says no route.
func pathVariants() []variant {
	var vs []variant
	for _, p := range []struct {
		proto llm.Protocol
		base  string
	}{
		{llm.AnthropicMessages, "/v1/messages"},
		{llm.OpenAIChat, "/v1/chat/completions"},
		{llm.OpenAIResponses, "/v1/responses"},
	} {
		dir, last := p.base[:strings.LastIndexByte(p.base, '/')], p.base[strings.LastIndexByte(p.base, '/')+1:]
		paths := []string{
			p.base, p.base + "/", p.base + "//", "/" + p.base, dir + "/" + p.base[len(dir):],
			dir + "/." + p.base[len(dir):], dir + "/x/.." + p.base[len(dir):], strings.ToUpper(p.base),
			dir + "/" + strings.ToUpper(last[:1]) + last[1:], p.base[:len(p.base)-1] + "%" + fmt.Sprintf("%02X", p.base[len(p.base)-1]),
			dir + "%2F" + last, p.base + "%2F", p.base + ";x", p.base + ".json", p.base + "?x=1",
			p.base + "%20", p.base + "/.", p.base + "/x", p.base + "/%2e",
		}
		for _, path := range paths {
			vs = append(vs, variant{ID: path, Proto: p.proto, Endpoint: endpointPath, Path: path})
		}
	}
	return vs
}

// callVariants repeat some count variants on the call endpoint itself.
func callVariants() []variant {
	pick := map[string]bool{
		"dup message content": true, "dup tool_result content": true, "dup system": true,
		"Content beside content": true, "UTF-8 BOM": true, "dup function_call_output output": true,
		"Content alone": true, "Type beside type": true,
	}
	var out []variant
	for _, v := range append(anthropicVariants(), responsesVariants()...) {
		if !pick[v.ID] || v.Endpoint != endpointCount {
			continue
		}
		v.Endpoint = endpointCall
		v.ID += " (call endpoint)"
		if v.Proto == llm.AnthropicMessages {
			model := `"model":"` + anthropicModel + `",`
			withMax := model + `"max_tokens":1,`
			v.Body = strings.Replace(v.Body, model, withMax, 1)
			rs := slices.Clone(v.Readings)
			for i := range rs {
				rs[i].Body = strings.Replace(rs[i].Body, model, withMax, 1)
			}
			v.Readings = rs
		} else {
			v.Body = strings.Replace(v.Body, `{"model":"`+openAIModel+`",`, `{"model":"`+openAIModel+`","max_output_tokens":16,`, 1)
			// No quota to generate: acceptance only (OpenAI validates before it checks quota),
			// the readings' markers kept for the codec's reading, their bodies not sent.
			rs := slices.Clone(v.Readings)
			for i := range rs {
				rs[i].Body = ""
			}
			v.Readings = rs
		}
		out = append(out, v)
	}
	return out
}

func allVariants() []variant {
	var vs []variant
	vs = append(vs, anthropicVariants()...)
	vs = append(vs, callVariants()...)
	vs = append(vs, chatVariants()...)
	vs = append(vs, responsesVariants()...)
	vs = append(vs, pathVariants()...)
	return vs
}
