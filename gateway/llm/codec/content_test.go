package codec

import (
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/gateway/llm"
)

// Content the model reads is decoded, however the client shapes it, and a shape the codec does not
// expect never fails the whole request: a search result (whose source is a string), a document's
// title and context, a block type the codec predates, and a shell call's stdout and stderr. The
// skim reads the same as the full decode.
func TestContentTheModelReads(t *testing.T) {
	for _, tc := range []struct {
		name string
		p    llm.Protocol
		body string
		want []string
	}{
		{"search result", llm.AnthropicMessages, `{"model":"m","max_tokens":1,"messages":[{"role":"user","content":[{"type":"text","text":"PROMPT"},` +
			`{"type":"search_result","source":"https://kb.example/a","title":"Runbook","content":[{"type":"text","text":"EVIL-1"}]}]}]}`,
			[]string{"PROMPT", "Runbook", "https://kb.example/a", "EVIL-1"}},
		{"search result in a tool result", llm.AnthropicMessages, `{"model":"m","max_tokens":1,"messages":[{"role":"user","content":"hi"},` +
			`{"role":"assistant","content":[{"type":"tool_use","id":"t","name":"kb","input":{}}]},` +
			`{"role":"user","content":[{"type":"tool_result","tool_use_id":"t","content":[{"type":"search_result","source":"https://kb.example/a","title":"Runbook","content":[{"type":"text","text":"EVIL-1"}]}]}]}]}`,
			[]string{"Runbook", "https://kb.example/a", "EVIL-1"}},
		{"document title and context", llm.AnthropicMessages, `{"model":"m","max_tokens":1,"messages":[{"role":"user","content":[` +
			`{"type":"document","source":{"type":"text","media_type":"text/plain","data":"quarterly notes"},"title":"Q3","context":"EVIL-2"}]}]}`,
			[]string{"Q3", "EVIL-2", "quarterly notes"}},
		{"a block type the codec predates", llm.AnthropicMessages, `{"model":"m","max_tokens":1,"messages":[{"role":"user","content":[` +
			`{"type":"future_block","content":[{"type":"text","text":"EVIL-3"}]}]}]}`,
			[]string{"EVIL-3"}},
		{"shell call output", llm.OpenAIResponses, `{"model":"m","input":[{"type":"shell_call_output","call_id":"c1","output":[` +
			`{"stdout":"EVIL-4 AWS_SECRET_ACCESS_KEY=abc","stderr":"warning","outcome":{"type":"exit","exit_code":0}}]}]}`,
			[]string{"EVIL-4", "warning"}},
	} {
		decoded, err := DecodeRequest(tc.p, []byte(tc.body))
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		skimmed, err := SkimRequest(tc.p, []byte(tc.body))
		if err != nil {
			t.Errorf("%s: skim: %v", tc.name, err)
			continue
		}
		last := func(r *llm.Request) []llm.Part { return r.Messages[len(r.Messages)-1].Parts }
		got := deepText(last(decoded))
		for _, w := range tc.want {
			if !strings.Contains(got, w) {
				t.Errorf("%s: reads %q, missing %q", tc.name, got, w)
			}
		}
		if s := deepText(last(skimmed)); s != got {
			t.Errorf("%s: skim reads %q, decode %q", tc.name, s, got)
		}
	}
}
