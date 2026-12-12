package claude

import (
	"net/http"
	"reflect"
	"testing"

	"github.com/asymptote-labs/agent-beacon/netproxy/adapter"
	"github.com/asymptote-labs/agent-beacon/netproxy/proxy"
)

const conversation = "/api/organizations/org/chat_conversations/conv/"

func completionGate(t *testing.T, a *Adapter, action, encoding string) proxy.Gate {
	t.Helper()
	h := http.Header{"Content-Type": {"application/json"}, "Content-Encoding": {encoding}}
	f := a.Open(exchange(conversation+action, h, "browser"))
	gate, ok := f.(proxy.Gate)
	if !ok {
		t.Fatalf("%s: expected a prompt gate, got %T", action, f)
	}
	return gate
}

func TestCompletionRoutes(t *testing.T) {
	a := newAdapter(&sink{}, nil)
	for _, path := range []string{
		conversation, conversation + "messages", conversation + "completion/resume",
		"/api/organizations/org/chat_conversations//completion",
		"/api/organizations//chat_conversations/conv/completion",
		"/unrelated/chat_conversations/conv/completion", service + "ReadAccountComposerNotice",
	} {
		if a.Open(exchange(path, nil, desktop)) != nil {
			t.Errorf("opened unrelated path %s", path)
		}
	}
	x := exchange(conversation+"completion", nil, desktop)
	x.Request.Method = http.MethodGet
	if a.Open(x) != nil {
		t.Error("opened GET")
	}
}

func TestCompletionEvents(t *testing.T) {
	s := &sink{}
	f := completionGate(t, newAdapter(s, nil), "completion?source=web", "")
	if f.Check([]byte(`{"prompt":"question","model":"requested"}`)) != nil {
		t.Fatal("request blocked")
	}
	f.Response(&http.Response{StatusCode: http.StatusOK, Header: streamHeader()})
	const response = `data: {"type":"conversation_ready"}

data: {"type":"message_start","message":{"id":"answer","model":"served"}}

data: {"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":"hidden"}}

data: {"type":"content_block_delta","index":0,"delta":{"type":"thinking_summary_delta","summary":{"summary":"Checking."}}}

data: {"type":"content_block_start","index":1,"content_block":{"type":"tool_use","name":"web_search","id":"call"}}

data: {"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\"query\":"}}

data: {"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"\"sky\"}"}}

data: {"type":"content_block_start","index":2,"content_block":{"type":"tool_result","content":"private"}}

data: {"type":"content_block_start","index":3,"content_block":{"type":"text","text":"The "}}

data: {"type":"content_block_delta","index":3,"delta":{"type":"text_delta","text":"sky is blue."}}

data: {"type":"message_stop"}

data: {"type":"message_stop"}`
	for i := 0; i < len(response); i++ {
		f.ResponseBody([]byte(response[i : i+1]))
	}
	f.Close(nil)
	p := adapter.Prompt{Conversation: "conv", ID: "answer", Text: "question", Model: "requested", Time: clock}
	r := adapter.Reply{Conversation: "conv", Prompt: "answer", ID: "answer", Text: "The sky is blue.", Model: "served", Time: clock,
		Reasoning: []string{"Checking."}, Tools: []adapter.ToolCall{{ID: "call", Name: "web_search", Input: `{"query":"sky"}`}}}
	if !reflect.DeepEqual(s.prompts, []adapter.Prompt{p}) || !reflect.DeepEqual(s.replies, []adapter.Reply{r}) || len(s.unrecorded) != 0 {
		t.Fatalf("prompts %+v replies %+v missed %v", s.prompts, s.replies, s.unrecorded)
	}
}

func TestEmptyCompletionPromptKeepsOnlyTheReply(t *testing.T) {
	const response = `data: {"type":"message_start","message":{"uuid":"new","parent_uuid":"original"}}

data: {"type":"content_block_delta","delta":{"type":"text_delta","text":"again"}}

data: {"type":"message_stop"}`
	for action, body := range map[string]string{
		"completion":       `{"prompt":"","model":"requested","attachments":[{"content":"private-file"}]}`,
		"retry_completion": `{"prompt":"","model":"requested"}`,
	} {
		t.Run(action, func(t *testing.T) {
			s := &sink{}
			f := completionGate(t, newAdapter(s, nil), action, "")
			f.Check([]byte(body))
			f.Response(&http.Response{StatusCode: http.StatusOK, Header: streamHeader()})
			f.ResponseBody([]byte(response))
			f.Close(nil)
			want := adapter.Reply{Conversation: "conv", Prompt: "original", ID: "new", Text: "again", Model: "requested", Time: clock}
			if len(s.prompts) != 0 || len(s.unrecorded) != 0 || !reflect.DeepEqual(s.replies, []adapter.Reply{want}) {
				t.Fatalf("prompts %+v replies %+v missed %v", s.prompts, s.replies, s.unrecorded)
			}
		})
	}
}

func TestCompletionFailures(t *testing.T) {
	const good = `{"prompt":"hello"}`
	const complete = `data: {"completion":"answer","stop_reason":"stop_sequence"}`
	const partial = `data: {"type":"content_block_delta","delta":{"type":"text_delta","text":"partial"}}`
	for name, tc := range map[string]struct {
		body, encoding, reply, replyEncoding string
		closeErr                             error
		prompts                              int
		want                                 string
	}{
		"invalid JSON":              {body: "{", reply: complete, want: "unreadable"},
		"missing prompt":            {body: `{"history":"private"}`, reply: complete, want: "unreadable"},
		"null prompt":               {body: `{"prompt":null}`, reply: complete, want: "unreadable"},
		"non-string prompt":         {body: `{"prompt":[]}`, reply: complete, want: "unreadable"},
		"bad gzip":                  {body: good, encoding: "gzip", want: "unreadable"},
		"unknown request encoding":  {body: good, encoding: "other", want: "unsupported_encoding"},
		"unknown response encoding": {body: good, replyEncoding: "other", prompts: 1, want: "unsupported_encoding"},
		"malformed event":           {body: good, reply: "data: {", prompts: 1, want: "unreadable"},
		"unknown response":          {body: good, reply: `data: {"type":"new_format"}`, prompts: 1, want: "unreadable"},
		"missing answer":            {body: good, reply: `data: {"type":"message_stop"}`, prompts: 1, want: "unreadable"},
		"incomplete":                {body: good, reply: partial, prompts: 1, want: "unreadable"},
		"cancelled":                 {body: good, reply: partial, closeErr: proxy.ErrIncomplete, prompts: 1},
		"upstream error":            {body: good, reply: `data: {"type":"error"}`, prompts: 1},
		"over gate limit":           {want: "unreadable"},
	} {
		t.Run(name, func(t *testing.T) {
			s := &sink{}
			f := completionGate(t, newAdapter(s, nil), "completion", tc.encoding)
			if tc.body != "" && f.Check([]byte(tc.body)) != nil {
				t.Fatal("blocked request")
			}
			h := streamHeader()
			h.Set("Content-Encoding", tc.replyEncoding)
			f.Response(&http.Response{StatusCode: http.StatusOK, Header: h})
			f.ResponseBody([]byte(tc.reply))
			f.Close(tc.closeErr)
			var want []string
			if tc.want != "" {
				want = []string{"claude_web:" + tc.want}
			}
			if len(s.prompts) != tc.prompts || len(s.replies) != 0 || !reflect.DeepEqual(s.unrecorded, want) {
				t.Fatalf("prompts %+v replies %+v missed %v, want %v", s.prompts, s.replies, s.unrecorded, want)
			}
		})
	}
}

func TestCompletionDenied(t *testing.T) {
	s := &sink{}
	f := completionGate(t, newAdapter(s, denyAll{}), "completion", "")
	resp := f.Check([]byte(`{"prompt":"hello"}`))
	f.Close(nil)
	if resp == nil || resp.StatusCode != http.StatusForbidden || len(s.prompts) != 1 || len(s.replies) != 0 {
		t.Fatalf("response %+v prompts %+v replies %+v", resp, s.prompts, s.replies)
	}
	resp.Body.Close()
}

func TestLegacyCompletion(t *testing.T) {
	s := &sink{}
	f := completionGate(t, newAdapter(s, nil), "completion", "")
	f.Check([]byte(`{"prompt":"hello"}`))
	f.Response(&http.Response{StatusCode: http.StatusOK, Header: streamHeader()})
	f.ResponseBody([]byte(`data: {"completion":"good"}

data: {"completion":"bye","stop_reason":"stop_sequence"}`))
	f.Close(nil)
	if len(s.prompts) != 1 || len(s.replies) != 1 || s.replies[0].Text != "goodbye" || s.prompts[0].ID == "" || s.prompts[0].ID != s.replies[0].Prompt {
		t.Fatalf("prompts %+v replies %+v", s.prompts, s.replies)
	}
}
