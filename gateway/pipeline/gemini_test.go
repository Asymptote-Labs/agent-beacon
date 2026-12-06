package pipeline

import (
	"reflect"
	"testing"

	"github.com/asymptote-labs/agent-beacon/gateway"
	"github.com/asymptote-labs/agent-beacon/gateway/llm"
	"github.com/asymptote-labs/agent-beacon/gateway/llm/codec"
)

func TestGeminiPathMetadataSurvivesDecode(t *testing.T) {
	c := &gateway.Call{
		Phase:    gateway.PhaseRequest,
		Protocol: llm.GeminiGenerateContent,
		Model:    "gemini-2.5-pro",
		Stream:   true,
		Body:     []byte(`{"contents":[{"role":"user","parts":[{"text":"hi"}]}]}`),
	}
	if err := decode(c); err != nil {
		t.Fatal(err)
	}
	if c.Request == nil || !c.Request.Stream || c.Model != "gemini-2.5-pro" {
		t.Errorf("call after decode = %+v, request %+v", c, c.Request)
	}
}

func TestGeminiReplyUsesResentHistoryTurnIndex(t *testing.T) {
	request := []byte(`{"contents":[` +
		`{"role":"model","parts":[{"functionCall":{"name":"run_shell_command","args":{"command":"npm test"}}}]},` +
		`{"role":"user","parts":[{"functionResponse":{"name":"run_shell_command","response":{"output":"ok"}}}]}` +
		`]}`)
	reply := []byte(`{"candidates":[{"content":{"parts":[{"functionCall":{"name":"run_shell_command","args":{"command":"npm test"}}}]}}]}`)
	c := &gateway.Call{Phase: gateway.PhaseResponse, Protocol: llm.GeminiGenerateContent, Body: reply, RequestBody: request}
	if err := decode(c); err != nil {
		t.Fatal(err)
	}
	history := []byte(`{"contents":[` +
		`{"role":"model","parts":[{"functionCall":{"name":"run_shell_command","args":{"command":"npm test"}}}]},` +
		`{"role":"user","parts":[{"functionResponse":{"name":"run_shell_command","response":{"output":"ok"}}}]},` +
		`{"role":"model","parts":[{"functionCall":{"name":"run_shell_command","args":{"command":"npm test"}}}]}]}`)
	h := &gateway.Call{Phase: gateway.PhaseRequest, Protocol: llm.GeminiGenerateContent, Body: history}
	if err := decode(h); err != nil {
		t.Fatal(err)
	}
	if err := codec.Expand(llm.GeminiGenerateContent, h.Request, 0); err != nil {
		t.Fatal(err)
	}
	got := []string{h.Request.Messages[0].Parts[0].Call.ID, c.Response.Parts[0].Call.ID, h.Request.Messages[2].Parts[0].Call.ID}
	if got[0] == got[1] || !reflect.DeepEqual(got[1:2], got[2:]) {
		t.Fatalf("earlier, reply, and resent IDs = %v", got)
	}
}
