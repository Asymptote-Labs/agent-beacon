package asymptoteobserve

import "testing"

func TestClassifyPiToolResult(t *testing.T) {
	ompMCP := map[string]interface{}{"serverName": "beacon-managed", "mcpToolName": "beacon_lookup"}
	for _, tc := range []struct {
		label    string
		result   PiToolResult
		action   string
		category string
		failed   bool
		mcp      bool
		server   string
		tool     string
	}{
		{"bash", PiToolResult{Name: "bash", Args: map[string]interface{}{"command": "ls"}}, "command.executed", "command", false, false, "", ""},
		{"bash with no command", PiToolResult{Name: "bash", Args: map[string]interface{}{"command": " "}}, "tool.completed", "tool", false, false, "", ""},
		{"ipython cell", PiToolResult{Name: "ipython", Args: map[string]interface{}{"code": "print(1)"}}, "command.executed", "command", false, false, "", ""},
		{"failed bash", PiToolResult{Name: "bash", Args: map[string]interface{}{"command": "false"}, Result: map[string]interface{}{"isError": true}}, "tool.failed", "tool", true, false, "", ""},
		{"older is_error", PiToolResult{Name: "grep", Result: map[string]interface{}{"is_error": true}}, "tool.failed", "tool", true, false, "", ""},
		{"status failed", PiToolResult{Name: "grep", Result: map[string]interface{}{"status": "Failed"}}, "tool.failed", "tool", true, false, "", ""},
		{"cell that raised", PiToolResult{Name: "ipython", Args: map[string]interface{}{"code": "1/0"}, Result: map[string]interface{}{"details": map[string]interface{}{"status": "error"}}}, "tool.failed", "tool", true, false, "", ""},
		// An interrupted cell did not fail.
		{"aborted cell", PiToolResult{Name: "ipython", Args: map[string]interface{}{"code": "sleep()"}, Result: map[string]interface{}{"details": map[string]interface{}{"status": "aborted"}}}, "command.executed", "command", false, false, "", ""},
		{"read of a file", PiToolResult{Name: "read", Args: map[string]interface{}{"path": "a.go"}, FilePath: "/w/a.go"}, "file.read", "file", false, false, "", ""},
		{"read of a URL", PiToolResult{Name: "read", Args: map[string]interface{}{"path": "https://example.com"}}, "tool.completed", "tool", false, false, "", ""},
		{"edit", PiToolResult{Name: "edit", FilePath: "/w/a.go"}, "file.modified", "file", false, false, "", ""},
		{"write", PiToolResult{Name: "write", FilePath: "/w/a.go"}, "file.created", "file", false, false, "", ""},
		{"MCP resource read", PiToolResult{Name: "read", Args: map[string]interface{}{"path": "MCP://docs/readme"}}, "mcp.tool_invoked", "mcp", false, true, "", ""},
		{"MCP call the runtime names", PiToolResult{Name: "mcp__beacon_managed_beacon_lookup", Details: ompMCP}, "mcp.tool_invoked", "mcp", false, true, "beacon-managed", "beacon_lookup"},
		// A failed MCP call is a failure and still says which server it reached.
		{"failed MCP call", PiToolResult{Name: "mcp__beacon_managed_beacon_lookup", Details: ompMCP, Result: map[string]interface{}{"isError": true}}, "tool.failed", "tool", true, true, "beacon-managed", "beacon_lookup"},
		{"minted MCP name alone", PiToolResult{Name: "mcp__beacon_managed_beacon_lookup"}, "mcp.tool_invoked", "mcp", false, true, "", ""},
		{"reversible MCP name", PiToolResult{Name: "mcp__github__create_issue"}, "mcp.tool_invoked", "mcp", false, true, "github", "create_issue"},
		// A custom tool's command argument is its author's, not a shell command.
		{"custom tool with a command argument", PiToolResult{Name: "deploy", Args: map[string]interface{}{"command": "rollout"}}, "tool.completed", "tool", false, false, "", ""},
	} {
		got := ClassifyPiToolResult(tc.result)
		if got.Action != tc.action || got.Category != tc.category || got.Failed != tc.failed || got.MCP != tc.mcp || got.MCPServer != tc.server || got.MCPTool != tc.tool {
			t.Errorf("%s: got %+v, want action %s category %s failed %v mcp %v server %q tool %q", tc.label, got, tc.action, tc.category, tc.failed, tc.mcp, tc.server, tc.tool)
		}
		wantSeverity := SeverityInfo
		if tc.failed {
			wantSeverity = SeverityHigh
		}
		if got.Severity != wantSeverity {
			t.Errorf("%s: severity = %s, want %s", tc.label, got.Severity, wantSeverity)
		}
	}
}
