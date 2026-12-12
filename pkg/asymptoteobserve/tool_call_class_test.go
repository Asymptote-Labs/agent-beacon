package asymptoteobserve

import (
	"strings"
	"testing"
)

// A tool's name says it was reached over MCP in the shared spellings on every harness and in the
// underscore spelling only on the harnesses that use it; a name in the MCP namespace no split can
// read is still MCP, with no block.
func TestMCPToolCall(t *testing.T) {
	for _, tc := range []struct {
		harness, name string
		ok            bool
		server, tool  string
	}{
		{HarnessClaudeDesktop, "mcp__widgets__weather_fetch", true, "widgets", "weather_fetch"},
		{HarnessGeminiCLI, "mcp_github_create_issue", true, "github", "create_issue"},
		{HarnessClaudeCode, "mcp_github_create_issue", false, "", ""},
		{HarnessOMP, "mcp__beacon_managed_beacon_lookup", true, "", ""},
		{HarnessClaudeCode, "Bash", false, "", ""},
	} {
		action, mcp, ok := MCPToolCall(tc.harness, tc.name)
		if ok != tc.ok || (ok && action != ActionMCPToolInvoked) {
			t.Errorf("MCPToolCall(%s, %s) = %q, %v; want ok %v", tc.harness, tc.name, action, ok, tc.ok)
			continue
		}
		server, tool := "", ""
		if mcp != nil {
			server, tool = mcp.Server, mcp.Tool
		}
		if server != tc.server || tool != tc.tool {
			t.Errorf("MCPToolCall(%s, %s) block = %q/%q, want %q/%q", tc.harness, tc.name, server, tool, tc.server, tc.tool)
		}
	}
}

// A chat app's answer is kept to ChatAnswerStringLimit, so its marker says cut only past that; a
// coding agent's answer is cut at the content limit.
func TestAnswerMarkerAnswersAgainstTheLimitThatApplies(t *testing.T) {
	answer := strings.Repeat("a", DefaultStringLimit+1)
	if m := AnswerMarker(HarnessClaudeDesktop, answer); m == nil || m.Truncated {
		t.Fatalf("chat app marker = %+v, want an answer under the chat limit not marked cut", m)
	}
	if m := AnswerMarker(HarnessClaudeCode, answer); m == nil || !m.Truncated {
		t.Fatalf("coding agent marker = %+v, want it marked cut at the content limit", m)
	}
	if m := AnswerMarker(HarnessChatGPTWeb, strings.Repeat("a", ChatAnswerStringLimit+1)); m == nil || !m.Truncated {
		t.Fatalf("chat app marker past the chat limit = %+v, want it marked cut", m)
	}
}
