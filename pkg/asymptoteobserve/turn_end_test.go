package asymptoteobserve

import "testing"

func TestPayloadlessTurnEnd(t *testing.T) {
	stop := Event{Event: EventInfo{Action: "tool.completed"}}
	if !PayloadlessTurnEnd(stop) {
		t.Fatal("payloadless Stop-hook completion was not recognized as a turn end")
	}
	callID := "call-1"
	for name, event := range map[string]Event{
		"call id": {GenAI: &GenAIInfo{Tool: &GenAIToolInfo{Call: &GenAIToolCallInfo{ID: callID}}}},
		"tool":    {Tool: &ToolInfo{Name: "Read"}},
		"command": {Command: &CommandInfo{Command: "true"}},
		"file":    {File: &FileInfo{Path: "a.go"}},
		"mcp":     {MCP: &MCPInfo{Server: "github"}},
	} {
		t.Run(name, func(t *testing.T) {
			if PayloadlessTurnEnd(event) {
				t.Fatal("tool-bearing event was recognized as a turn end")
			}
		})
	}
}
