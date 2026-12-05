package codec

import (
	"reflect"
	"testing"

	"github.com/asymptote-labs/agent-beacon/gateway/llm"
)

// Expanding a skimmed request decodes the elided messages from an index on, and the earlier one
// holding the call a tool result among them answers, as a full decode has them, and leaves the
// elided volume that of what stays elided.
func TestExpand(t *testing.T) {
	body := []byte(`{"model":"m","messages":[` +
		`{"role":"user","content":"u0"},` +
		`{"role":"assistant","content":[{"type":"tool_use","id":"t1","name":"Bash","input":{"command":"ls"}}]},` +
		`{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":"a.txt"}]},` +
		`{"role":"assistant","content":"ok"},` +
		`{"role":"user","content":"u2"},` +
		`{"role":"assistant","content":"done"},` +
		`{"role":"user","content":"next"}]}`)
	full, err := DecodeRequest(llm.AnthropicMessages, body)
	if err != nil {
		t.Fatal(err)
	}
	same := func(r *llm.Request, i int) bool {
		m := r.Messages[i]
		m.Raw, m.RawHash, m.ChainHash = nil, 0, 0
		return reflect.DeepEqual(m, full.Messages[i])
	}
	r, err := SkimRequest(llm.AnthropicMessages, body)
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []bool{true, true, true, true, true, false, false} {
		if r.Messages[i].Elided != want {
			t.Fatalf("skim: message %d elided %t, want %t", i, r.Messages[i].Elided, want)
		}
	}
	if err := Expand(llm.AnthropicMessages, r, 2); err != nil {
		t.Fatal(err)
	}
	if !r.Messages[0].Elided {
		t.Error("message 0, before the expansion and holding no answered call, was decoded")
	}
	for i := 1; i < len(r.Messages); i++ {
		if r.Messages[i].Elided || !same(r, i) {
			t.Errorf("message %d not decoded as a full decode has it: %+v", i, r.Messages[i])
		}
	}
	want := llm.Inventory{}
	want.AddMessages(full.Messages[:1])
	if !reflect.DeepEqual(r.Elided, want) {
		t.Errorf("elided %v, want %v (message 0's)", r.Elided, want)
	}

	if err := Expand(llm.AnthropicMessages, r, 0); err != nil {
		t.Fatal(err)
	}
	for i := range r.Messages {
		if r.Messages[i].Elided || !same(r, i) {
			t.Errorf("after expanding from 0: message %d %+v", i, r.Messages[i])
		}
	}
	if r.Elided != nil {
		t.Errorf("elided %v after expanding everything", r.Elided)
	}
}

func TestExpandGeminiBindsGeneratedCallIDs(t *testing.T) {
	body := []byte(`{"contents":[` +
		`{"role":"user","parts":{"text":"start"}},` +
		`{"role":"model","parts":{"functionCall":{"name":"read","args":{"path":"a.go"}},"thoughtSignature":"turn-a"}},` +
		`{"role":"user","parts":{"functionResponse":{"name":"read","response":{"text":"a"}}}},` +
		`{"role":"model","parts":{"functionCall":{"name":"read","args":{"path":"b.go"}},"thoughtSignature":"turn-b"}},` +
		`{"role":"user","parts":{"functionResponse":{"name":"read","response":{"text":"b"}}}}` +
		`]}`)
	full, err := DecodeRequest(llm.GeminiGenerateContent, body)
	if err != nil {
		t.Fatal(err)
	}
	got, err := SkimRequest(llm.GeminiGenerateContent, body)
	if err != nil {
		t.Fatal(err)
	}
	if err := Expand(llm.GeminiGenerateContent, got, 0); err != nil {
		t.Fatal(err)
	}
	for i := range got.Messages {
		got.Messages[i].Raw = nil
		got.Messages[i].RawHash = 0
		got.Messages[i].ChainHash = 0
	}
	got.Elided = nil
	if !reflect.DeepEqual(got, full) {
		t.Fatalf("expanded request differs from full decode:\nexpanded: %+v\nfull: %+v", got, full)
	}
}
