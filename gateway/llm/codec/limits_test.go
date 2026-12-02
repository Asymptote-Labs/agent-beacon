package codec

import (
	"errors"
	"strconv"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/gateway/llm"
)

// A tool result nested in a tool result's content has its text read rather than decoded as blocks:
// nothing in it is lost, the skim and the full decode agree, and depth does not multiply the work.
func TestNestedToolResultText(t *testing.T) {
	nest := func(depth int, inner string, early bool) string {
		open, close := `{"type":"tool_result","tool_use_id":"t","content":`, `}`
		if early {
			open, close = `{"content":`, `,"type":"tool_result","tool_use_id":"t"}`
		}
		return strings.Repeat("["+open, depth) + inner + strings.Repeat(close+"]", depth)
	}
	for _, early := range []bool{false, true} {
		body := `{"model":"m","max_tokens":1,"messages":[{"role":"user","content":"hi"},` +
			`{"role":"assistant","content":[{"type":"tool_use","id":"t","name":"Read","input":{}}]},` +
			`{"role":"user","content":` + nest(3, `[{"type":"text","text":"deep secret"}]`, early) + `}]}`
		decoded, err := DecodeRequest(llm.AnthropicMessages, []byte(body))
		if err != nil {
			t.Fatalf("early=%v: %v", early, err)
		}
		skimmed, err := SkimRequest(llm.AnthropicMessages, []byte(body))
		if err != nil {
			t.Fatalf("early=%v: skim: %v", early, err)
		}
		last := func(r *llm.Request) []llm.Part { return r.Messages[len(r.Messages)-1].Parts }
		got := deepText(last(decoded))
		if !strings.Contains(got, "deep secret") {
			t.Errorf("early=%v: nested result text %q, want it to keep %q", early, got, "deep secret")
		}
		if skim := deepText(last(skimmed)); skim != got {
			t.Errorf("early=%v: skim reads %q, decode %q", early, skim, got)
		}
	}
}

// deepText joins the text of parts and of every tool result inside them.
func deepText(parts []llm.Part) string {
	var b strings.Builder
	for _, p := range parts {
		switch p.Kind {
		case llm.PartText:
			b.WriteString(p.Text)
		case llm.PartToolResult:
			b.WriteString(deepText(p.Result.Parts))
		}
	}
	return b.String()
}

// Unknown Responses item types are listed once each, in order of first appearance, up to
// maxUnknownItemTypes.
func TestUnknownItemTypesBounded(t *testing.T) {
	var items []string
	for i := range 3 * maxUnknownItemTypes {
		items = append(items, `{"type":"t`+strconv.Itoa(i%(2*maxUnknownItemTypes))+`"}`)
	}
	r, err := DecodeRequest(llm.OpenAIResponses, []byte(`{"model":"m","input":[`+strings.Join(items, ",")+`]}`))
	if err != nil {
		t.Fatal(err)
	}
	var listed []string
	for _, u := range r.Unknown {
		if typ, ok := strings.CutPrefix(u, "input.item="); ok {
			listed = append(listed, typ)
		}
	}
	if len(listed) != maxUnknownItemTypes || listed[0] != "t0" || listed[maxUnknownItemTypes-1] != "t"+strconv.Itoa(maxUnknownItemTypes-1) {
		t.Errorf("listed %d types %v..., want the first %d distinct in order", len(listed), listed[:min(3, len(listed))], maxUnknownItemTypes)
	}
}

// A message array past maxMessages is not decoded; one at it is.
func TestMaxMessages(t *testing.T) {
	msgs := func(n int) []byte {
		return []byte(`{"model":"m","messages":[` + strings.Repeat(`{"role":"user","content":"x"},`, n-1) + `{"role":"user","content":"x"}]}`)
	}
	for _, p := range []llm.Protocol{llm.AnthropicMessages, llm.OpenAIChat} {
		if _, err := SkimRequest(p, msgs(maxMessages)); err != nil {
			t.Errorf("%s: %d messages: %v", p, maxMessages, err)
		}
		if _, err := SkimRequest(p, msgs(maxMessages+1)); !errors.Is(err, errTooManyMessages) {
			t.Errorf("%s: %d messages: err %v, want errTooManyMessages", p, maxMessages+1, err)
		}
	}
}
