package asymptoteobserve

import (
	"strings"
	"testing"
)

// Each field is cut at its class's limit in fieldLimits, whichever typed sanitizer cleans it: a
// field moved to the wrong class, or a sanitizer that sets its own limit, keeps the wrong number of
// bytes here.
func TestSanitizeEventCutsEachFieldAtItsClassLimit(t *testing.T) {
	long := strings.Repeat("x", 3*DefaultStringLimit)
	event := NewEvent(NewEventOptions{Action: "tool.invoked", Harness: HarnessInfo{Name: "test"}, Message: long})
	event.Prompt = &PromptInfo{Text: long}
	event.Command = &CommandInfo{Output: long}
	event.Tool = &ToolInfo{Path: long}
	event.Model = long
	event.Run = &RunInfo{Branch: long}
	event.MCP = &MCPInfo{Server: long}
	event.GenAI = &GenAIInfo{
		Input:     &GenAIInputInfo{Messages: long},
		Output:    &GenAIOutputInfo{Messages: long},
		Retrieval: &GenAIRetrievalInfo{QueryText: long},
		Request:   &GenAIRequestInfo{Model: long},
		Tool: &GenAIToolInfo{Name: long, Call: &GenAIToolCallInfo{
			ID: long, Arguments: map[string]any{"query": long}, Result: long,
		}},
	}
	event.Raw = map[string]any{"payload": map[string]any{"body": long}}

	got := SanitizeEvent(event, 1<<20)
	for _, tc := range []struct {
		field string
		class fieldClass
		value string
	}{
		{"message", contentField, got.Message},
		{"prompt.text", contentField, got.Prompt.Text},
		{"command.output", contentField, got.Command.Output},
		{"gen_ai.input.messages", contentField, got.GenAI.Input.Messages.(string)},
		{"gen_ai.output.messages", contentField, got.GenAI.Output.Messages.(string)},
		{"gen_ai.retrieval.query.text", contentField, got.GenAI.Retrieval.QueryText},
		{"gen_ai.tool.call.arguments", contentField, got.GenAI.Tool.Call.Arguments.(map[string]any)["query"].(string)},
		{"gen_ai.tool.call.result", contentField, got.GenAI.Tool.Call.Result.(string)},
		{"raw", contentField, got.Raw["payload"].(map[string]any)["body"].(string)},
		{"model", identifierField, got.Model},
		{"tool.path", identifierField, got.Tool.Path},
		{"run.branch", identifierField, got.Run.Branch},
		{"mcp.server", identifierField, got.MCP.Server},
		{"gen_ai.request.model", identifierField, got.GenAI.Request.Model},
		{"gen_ai.tool.name", identifierField, got.GenAI.Tool.Name},
		{"gen_ai.tool.call.id", identifierField, got.GenAI.Tool.Call.ID},
	} {
		// TruncateString keeps at most limit bytes, its mark included.
		if limit := tc.class.limit(); len(tc.value) > limit || len(tc.value) <= limit-len(truncatedMark) {
			t.Errorf("%s kept %d bytes, want it cut at its class limit %d", tc.field, len(tc.value), limit)
		}
	}
}
