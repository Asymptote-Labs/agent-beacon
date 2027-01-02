package codec

import (
	"testing"

	"github.com/asymptote-labs/agent-beacon/gateway/llm"
)

// A marker comes off wherever clients put one, leaving the bytes the client sends once it moved
// the marker on; a cache_control member that is content stays.
func TestWithoutCacheMarkers(t *testing.T) {
	const cc = `"cache_control":{"type":"ephemeral"}`
	for _, tc := range []struct{ name, in, want string }{
		{"last member of a part",
			`{"role":"user","content":[{"type":"text","text":"hi",` + cc + `}]}`,
			`{"role":"user","content":[{"type":"text","text":"hi"}]}`},
		{"first member of a part",
			`{"role":"user","content":[{` + cc + `,"type":"text","text":"hi"}]}`,
			`{"role":"user","content":[{"type":"text","text":"hi"}]}`},
		{"only member", `{"role":"user","content":[{` + cc + `}]}`, `{"role":"user","content":[{}]}`},
		{"spaced", `{"role": "user", "content": [{"type": "text", "text": "hi", "cache_control": {"type": "ephemeral"}}]}`,
			`{"role": "user", "content": [{"type": "text", "text": "hi"}]}`},
		{"on the message", `{"role":"user","content":"hi",` + cc + `}`, `{"role":"user","content":"hi"}`},
		{"on an assistant's tool call",
			`{"role":"assistant","content":[{"type":"text","text":"ok"},{"type":"tool_use","id":"t1","name":"Bash","input":{"command":"pwd"},` + cc + `}]}`,
			`{"role":"assistant","content":[{"type":"text","text":"ok"},{"type":"tool_use","id":"t1","name":"Bash","input":{"command":"pwd"}}]}`},
		{"in a tool result's content",
			`{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":[{"type":"text","text":"out",` + cc + `}]}]}`,
			`{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":[{"type":"text","text":"out"}]}]}`},
		{"in a tool call's input",
			`{"role":"assistant","content":[{"type":"tool_use","id":"t1","name":"x","input":{` + cc + `}}]}`,
			`{"role":"assistant","content":[{"type":"tool_use","id":"t1","name":"x","input":{` + cc + `}}]}`},
		{"in text", `{"role":"user","content":"set \"cache_control\":{} please"}`,
			`{"role":"user","content":"set \"cache_control\":{} please"}`},
		{"none", `{"role":"user","content":"hi"}`, `{"role":"user","content":"hi"}`},
		{"duplicate markers after kept member",
			`{"role":"user",` + cc + `,` + cc + `}`,
			`{"role":"user"}`},
		{"duplicate markers between kept members",
			`{"role":"user",` + cc + `,` + cc + `,"content":"hi"}`,
			`{"role":"user","content":"hi"}`},
		{"duplicate leading markers before kept member",
			`{` + cc + `,` + cc + `,"role":"user"}`,
			`{"role":"user"}`},
		{"duplicate markers only",
			`{` + cc + `,` + cc + `}`,
			`{}`},
		{"duplicate markers in content part and message",
			`{"role":"user","content":[{"type":"text","text":"hi",` + cc + `,` + cc + `}],` + cc + `,` + cc + `}`,
			`{"role":"user","content":[{"type":"text","text":"hi"}]}`},
		{"duplicate markers with whitespace",
			`{"role": "user" , "cache_control": {"type": "ephemeral"} , "cache_control": {"type": "ephemeral"} , "content": "hi"}`,
			`{"role": "user" , "content": "hi"}`},
		{"leading marker plus consecutive trailing markers",
			`{` + cc + `,"role":"user",` + cc + `,` + cc + `}`,
			`{"role":"user"}`},
		{"three consecutive markers after kept member",
			`{"role":"user",` + cc + `,` + cc + `,` + cc + `}`,
			`{"role":"user"}`},
		{"malformed content array does not overlap spans",
			`{"content":[{"a":1","}],":1":1,"cache_control":1}]`,
			`{"content":[{"a":1","}],":1":1,"cache_control":1}]`},
	} {
		if got := string(WithoutCacheMarkers([]byte(tc.in))); got != tc.want {
			t.Errorf("%s:\n got %s\nwant %s", tc.name, got, tc.want)
		}
	}
}

// A message's chain hash is its hash once the client moved its marker on, wherever the marker sat,
// on the call that measures it and on every call the memo replays it for.
func TestChainHashIgnoresCacheMarkers(t *testing.T) {
	const cc = `,"cache_control":{"type":"ephemeral"}`
	for _, tc := range []struct{ name, marked, unmarked string }{
		{"assistant's tool call",
			`{"role":"assistant","content":[{"type":"text","text":"done"},{"type":"tool_use","id":"t1","name":"Bash","input":{"command":"pwd"}` + cc + `}]}`,
			`{"role":"assistant","content":[{"type":"text","text":"done"},{"type":"tool_use","id":"t1","name":"Bash","input":{"command":"pwd"}}]}`},
		{"tool result's content",
			`{"role":"user","content":[{"type":"tool_result","tool_use_id":"t0","content":[{"type":"text","text":"/w"` + cc + `}]}]}`,
			`{"role":"user","content":[{"type":"tool_result","tool_use_id":"t0","content":[{"type":"text","text":"/w"}]}]}`},
		{"user text", `{"role":"user","content":[{"type":"text","text":"go on"` + cc + `}]}`,
			`{"role":"user","content":[{"type":"text","text":"go on"}]}`},
		{"the message", `{"role":"user","content":"go on"` + cc + `}`, `{"role":"user","content":"go on"}`},
		{"duplicate markers on the message", `{"role":"user","content":"go on"` + cc + cc + `}`, `{"role":"user","content":"go on"}`},
	} {
		skim := func(elem string) llm.Message {
			t.Helper()
			body := `{"model":"m","messages":[{"role":"user","content":"run pwd"},` + elem + `,{"role":"assistant","content":"ok"},{"role":"user","content":"next"}]}`
			r, err := SkimRequest(llm.AnthropicMessages, []byte(body))
			if err != nil {
				t.Fatal(err)
			}
			return r.Messages[1]
		}
		for range 2 { // measured, then replayed from the memo
			m, u := skim(tc.marked), skim(tc.unmarked)
			if m.RawHash == u.RawHash {
				t.Fatalf("%s: different bytes hashed equal", tc.name)
			}
			if m.ChainHash != u.RawHash || u.ChainHash != u.RawHash {
				t.Fatalf("%s: chain hashes %x and %x, want both the unmarked message's hash %x", tc.name, m.ChainHash, u.ChainHash, u.RawHash)
			}
		}
	}
}
