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

func TestExpandGeminiDecodesCallForUnmatchedExplicitResultID(t *testing.T) {
	body := []byte(`{"contents":[` +
		`{"role":"model","parts":{"functionCall":{"name":"read","args":{"path":"old.go"}}}},` +
		`{"role":"user","parts":{"functionResponse":{"name":"read","response":{"text":"old"},"id":"read-1730000000000-random"}}},` +
		`{"role":"model","parts":{"text":"done"}},` +
		`{"role":"user","parts":{"text":"next"}}` +
		`]}`)
	full, err := DecodeRequest(llm.GeminiGenerateContent, body)
	if err != nil {
		t.Fatal(err)
	}
	skimmed, err := SkimRequest(llm.GeminiGenerateContent, body)
	if err != nil {
		t.Fatal(err)
	}
	if !skimmed.Messages[0].Elided || !skimmed.Messages[1].Elided {
		t.Fatalf("old call and result were not elided: %+v", skimmed.Messages[:2])
	}
	if err := Expand(llm.GeminiGenerateContent, skimmed, 1); err != nil {
		t.Fatal(err)
	}
	fullCalls, fullResults := geminiMessageIDs(full.Messages)
	skimCalls, skimResults := geminiMessageIDs(skimmed.Messages)
	if !reflect.DeepEqual(skimCalls, fullCalls) || !reflect.DeepEqual(skimResults, fullResults) {
		t.Fatalf("expanded calls/results %v/%v, full %v/%v", skimCalls, skimResults, fullCalls, fullResults)
	}
}

func TestExpandGeminiSystemInstructionKeepsContentsCallIndexes(t *testing.T) {
	call := `{"functionCall":{"name":"run_shell_command","args":{"command":"go test ./..."}}}`
	priorContents := `{"role":"model","parts":[` + call + `]},` +
		`{"role":"user","parts":[{"functionResponse":{"name":"run_shell_command","response":{"output":"ok"}}}]}`
	body := []byte(`{"systemInstruction":{"parts":[{"text":"Be concise"}]},"contents":[` +
		priorContents + `,` +
		`{"role":"model","parts":[` + call + `]},` +
		`{"role":"user","parts":[{"text":"continue"}]}` +
		`]}`)
	full, err := DecodeRequest(llm.GeminiGenerateContent, body)
	if err != nil {
		t.Fatal(err)
	}
	skimmed, err := SkimRequest(llm.GeminiGenerateContent, body)
	if err != nil {
		t.Fatal(err)
	}
	if len(skimmed.Messages) != 5 || !skimmed.Messages[1].Elided {
		t.Fatalf("skim did not elide history: %+v", skimmed.Messages)
	}
	if err := Expand(llm.GeminiGenerateContent, skimmed, 0); err != nil {
		t.Fatal(err)
	}
	fullCalls, _ := geminiMessageIDs(full.Messages)
	expandedCalls, _ := geminiMessageIDs(skimmed.Messages)
	if !reflect.DeepEqual(expandedCalls, fullCalls) {
		t.Fatalf("expanded calls %v, full calls %v", expandedCalls, fullCalls)
	}

	reply := []byte(`{"candidates":[{"content":{"parts":[` + call + `]}}]}`)
	request := []byte(`{"systemInstruction":{"parts":[{"text":"Be concise"}]},"contents":[` + priorContents + `]}`)
	response, err := DecodeResponseWithRequest(llm.GeminiGenerateContent, reply, request)
	if err != nil {
		t.Fatal(err)
	}
	if len(fullCalls) != 2 || fullCalls[0] == fullCalls[1] || response.Parts[0].Call.ID != fullCalls[1] {
		t.Fatalf("full and reply call IDs = %v, %q", fullCalls, response.Parts[0].Call.ID)
	}
}

func TestIndexGeminiRequestCallsStartsAtChangedSuffix(t *testing.T) {
	body := []byte(`{"contents":[` +
		`{"role":"model","parts":[{"functionCall":{"name":"read","args":{"path":"before.go"}}}]},` +
		`{"role":"user","parts":[{"text":"middle"}]},` +
		`{"role":"model","parts":[{"functionCall":{"name":"read","args":{"path":"after.go"}}}]}` +
		`]}`)
	req, err := SkimRequest(llm.GeminiGenerateContent, body)
	if err != nil {
		t.Fatal(err)
	}
	if err := Expand(llm.GeminiGenerateContent, req, 0); err != nil {
		t.Fatal(err)
	}
	calls, _ := geminiMessageIDs(req.Messages)
	if len(calls) != 2 {
		t.Fatalf("call IDs = %v", calls)
	}

	// If the indexing pass reparses messages before start, this deliberately different raw call
	// would replace the already-decoded first call's ID.
	req.Messages[0].Raw = []byte(`{"role":"model","parts":[{"functionCall":{"name":"changed","args":{}}}]}`)
	indexGeminiRequestCalls(req.Messages, nil, 1)
	after, _ := geminiMessageIDs(req.Messages)
	if !reflect.DeepEqual(after, calls) {
		t.Fatalf("indexing suffix changed earlier call IDs: before %v, after %v", calls, after)
	}
}
