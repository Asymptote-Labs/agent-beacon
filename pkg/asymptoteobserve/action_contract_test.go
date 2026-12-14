package asymptoteobserve

import "testing"

// A runtime's nested call id is read where its own contract row says, under any spelling of its
// name, and nowhere else: another runtime's nested place, or a tool argument, is not this runtime
// naming its call.
func TestToolCallIDFromEnvelopeReadsOnlyTheRuntimesOwnPlaces(t *testing.T) {
	antigravityCall := map[string]interface{}{"toolCall": map[string]interface{}{"id": "call_ag"}}
	for name, tc := range map[string]struct {
		harness  string
		envelope map[string]interface{}
		want     string
	}{
		"cline":              {"cline", map[string]interface{}{"toolCall": map[string]interface{}{"toolCallId": "toolu_c"}}, "toolu_c"},
		"cline snake object": {"cline", map[string]interface{}{"tool_call": map[string]interface{}{"toolCallId": "toolu_s"}}, "toolu_s"},
		"antigravity flag":   {"antigravity", antigravityCall, "call_ag"},
		"antigravity name":   {"antigravity_cli", antigravityCall, "call_ag"},
		"hermes":             {"hermes", map[string]interface{}{"extra": map[string]interface{}{"tool_call_id": "call_h"}}, "call_h"},
		"top level first": {"cline", map[string]interface{}{
			"tool_use_id": "toolu_top",
			"toolCall":    map[string]interface{}{"toolCallId": "toolu_nested"},
		}, "toolu_top"},
		"another runtime's place": {"claude", antigravityCall, ""},
		"tool argument":           {"claude", map[string]interface{}{"tool_input": map[string]interface{}{"tool_use_id": "forged"}}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			if got := ToolCallIDFromEnvelope(tc.harness, tc.envelope); got != tc.want {
				t.Fatalf("ToolCallIDFromEnvelope(%q) = %q, want %q", tc.harness, got, tc.want)
			}
		})
	}
}

// Kimi Code's turn_id counts per agent from 0, so a Kimi payload names no prompt; the same
// spelling from Codex still lands in prompt.id.
func TestPromptIDFromEnvelopeSkipsSpellingsTheContractRejects(t *testing.T) {
	turn := map[string]interface{}{"turn_id": float64(0)}
	for _, harness := range []string{"kimi", "kimi_code"} {
		if got := PromptIDFromEnvelope(harness, turn); got != "" {
			t.Fatalf("PromptIDFromEnvelope(%q) = %q, want none", harness, got)
		}
	}
	if got := PromptIDFromEnvelope("codex", map[string]interface{}{"turn_id": "turn-1"}); got != "turn-1" {
		t.Fatalf("PromptIDFromEnvelope(codex) = %q, want turn-1", got)
	}
}
