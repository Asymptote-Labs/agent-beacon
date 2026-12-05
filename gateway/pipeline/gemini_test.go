package pipeline

import (
	"testing"

	"github.com/asymptote-labs/agent-beacon/gateway"
	"github.com/asymptote-labs/agent-beacon/gateway/llm"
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
