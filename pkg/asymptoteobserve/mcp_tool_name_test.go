package asymptoteobserve

import "testing"

func TestSplitMCPToolName(t *testing.T) {
	for _, tc := range []struct {
		name         string
		server, tool string
		ok, isMCP    bool
	}{
		{"mcp__notion__create_page", "notion", "create_page", true, true},
		// The tool keeps a separator of its own.
		{"mcp__github__issues__create", "github", "issues__create", true, true},
		{" MCP__github__create_issue ", "github", "create_issue", true, true},
		// Cursor's spelling names a tool and no server.
		{"MCP:search", "", "search", true, true},
		{"mcp:", "", "", false, false},
		// Oh My Pi's minted spelling is MCP activity whose server the name cannot give.
		{"mcp__beacon_managed_beacon_lookup", "", "", false, true},
		{"mcp__github_create_issue", "", "", false, true},
		// A separator with nothing on one side names nothing.
		{"mcp__github__", "", "", false, true},
		{"mcp____create_issue", "", "", false, true},
		{"mcp__", "", "", false, false},
		{"Bash", "", "", false, false},
		{"github__create_issue", "", "", false, false},
		{"", "", "", false, false},
	} {
		server, tool, ok := SplitMCPToolName(tc.name)
		if server != tc.server || tool != tc.tool || ok != tc.ok {
			t.Errorf("SplitMCPToolName(%q) = (%q, %q, %v), want (%q, %q, %v)", tc.name, server, tool, ok, tc.server, tc.tool, tc.ok)
		}
		if got := IsMCPToolName(tc.name); got != tc.isMCP {
			t.Errorf("IsMCPToolName(%q) = %v, want %v", tc.name, got, tc.isMCP)
		}
	}
}

func TestSplitOpenClawMCPToolName(t *testing.T) {
	for _, tc := range []struct {
		name         string
		server, tool string
		ok           bool
	}{
		{"github__create_issue", "github", "create_issue", true},
		// OpenClaw's harness bridges mint Claude-style names; the server is not "mcp".
		{"mcp__openclaw__automations", "openclaw", "automations", true},
		{"mcp__openclaw__", "", "", false},
		// Two segments is OpenClaw's own spelling, whatever the server is called.
		{"mcp__create_issue", "mcp", "create_issue", true},
		{"exec", "", "", false},
		{"trailing__", "", "", false},
		{"__leading", "", "", false},
		{"", "", "", false},
	} {
		server, tool, ok := SplitOpenClawMCPToolName(tc.name)
		if server != tc.server || tool != tc.tool || ok != tc.ok {
			t.Errorf("SplitOpenClawMCPToolName(%q) = (%q, %q, %v), want (%q, %q, %v)", tc.name, server, tool, ok, tc.server, tc.tool, tc.ok)
		}
	}
}

func TestSplitUnderscoreMCPToolName(t *testing.T) {
	for _, tc := range []struct {
		harness, name string
		server, tool  string
		ok            bool
	}{
		{HarnessGeminiCLI, "mcp_github_list_issues", "github", "list_issues", true},
		{HarnessGeminiCLI, "mcp__github__list_issues", "github", "list_issues", true},
		{HarnessVSCodeCopilot, "mcp_github_mcp_se_get_issue", "github_mcp_se", "get_issue", true},
		{HarnessVSCodeCopilot, "mcp_linear_get", "linear", "get", true},
		// Oh My Pi's minted spelling names no server, on any harness.
		{HarnessGeminiCLI, "mcp__beacon_managed_beacon_lookup", "", "", false},
		{HarnessGeminiCLI, "mcp_github_", "", "", false},
		{HarnessGeminiCLI, "read_file", "", "", false},
		// Another harness reads only the shared spellings.
		{HarnessClaudeCode, "mcp_github_list_issues", "", "", false},
		{HarnessClaudeCode, "MCP__github__list_issues", "github", "list_issues", true},
	} {
		server, tool, ok := SplitUnderscoreMCPToolName(tc.harness, tc.name)
		if server != tc.server || tool != tc.tool || ok != tc.ok {
			t.Errorf("SplitUnderscoreMCPToolName(%q, %q) = (%q, %q, %v), want (%q, %q, %v)", tc.harness, tc.name, server, tool, ok, tc.server, tc.tool, tc.ok)
		}
	}
	if server, tool, ok := SplitMCPToolName(JoinMCPToolName("github", "issues__create")); !ok || server != "github" || tool != "issues__create" {
		t.Fatalf("JoinMCPToolName does not read back: %q %q %v", server, tool, ok)
	}
}
