package mcpaudit

import (
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/inventory"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
)

// Claude Code names a configured "my.server" mcp__my_server__<tool>, so its
// calls belong to that server, and it is never listed as unused.
func TestAuditJoinsSanitizedServerNames(t *testing.T) {
	config := []inventory.MCPServer{
		cfg("claude_code", "my.server", "user.json", "/mcpServers/my.server"),
		cfg("claude_code", "idle", "user.json", "/mcpServers/idle"),
	}
	call := event("claude_code", "mcp.tool_invoked", "1", "", "mcp__my_server__ping", 0)
	listed := event("claude_code", "mcp.tool_listed", "", "my_server", "ping", 0)
	r, err := Scan(config, "", cutoff, cutoff.Add(time.Minute), stream(call, listed), false)
	if err != nil || len(r.OutsideConfig) != 0 || len(r.Servers) != 2 {
		t.Fatalf("report: %+v, %v", r, err)
	}
	if row := r.Servers[1]; row.Name != "my.server" || row.Status != Used || row.Calls != 1 || len(row.Tools) != 1 || !row.Tools[0].Advertised {
		t.Fatalf("sanitized call not joined to its config: %+v", row)
	}
	unused, err := Scan(config, "", cutoff, cutoff.Add(time.Minute), stream(call), true)
	if err != nil || len(unused.Servers) != 1 || unused.Servers[0].Name != "idle" {
		t.Fatalf("unused report: %+v, %v", unused, err)
	}
}

// Two configured names that a tool name spells the same way cannot be told
// apart by their calls, so neither is attributed nor called unused.
func TestAuditCollidingServerNamesAreAmbiguous(t *testing.T) {
	config := []inventory.MCPServer{
		cfg("claude_code", "my.server", "user.json", "/mcpServers/my.server"),
		cfg("claude_code", "my server", "user.json", "/mcpServers/my server"),
		cfg("claude_code", "idle", "user.json", "/mcpServers/idle"),
	}
	call := event("claude_code", "mcp.tool_invoked", "1", "", "mcp__my_server__ping", 0)
	r, err := Scan(config, "", cutoff, cutoff.Add(time.Minute), stream(call), false)
	if err != nil || r.UnattributedActivity != 1 || len(r.OutsideConfig) != 0 || len(r.Servers) != 3 {
		t.Fatalf("report: %+v, %v", r, err)
	}
	for _, row := range r.Servers[1:] {
		if row.Status != PossiblyUsed || row.Calls != 0 {
			t.Fatalf("colliding config row: %+v", row)
		}
	}
	unused, err := Scan(config, "", cutoff, cutoff.Add(time.Minute), stream(event("claude_code", "mcp.tool_invoked", "2", "idle", "get", 0)), true)
	if err != nil || len(unused.Servers) != 0 {
		t.Fatalf("colliding names listed as unused: %+v, %v", unused, err)
	}
}

// A hook runtime without call ids records an MCP call before (tool.invoked) and
// after (mcp.tool_invoked or tool.failed) it runs: that is one call each.
func TestAuditUnkeyedHookCallsCountOnce(t *testing.T) {
	hook := func(action, tool string, offset time.Duration) schema.Event {
		e := event("kiro_cli", action, "", "files", tool, offset)
		e.Harness.CollectionMethod = "hook"
		return e
	}
	single := event("junie_cli", "mcp.tool_invoked", "", "files", "read", 0)
	r, err := Scan(nil, "", cutoff, cutoff.Add(time.Minute), stream(
		hook("tool.invoked", "read", 0), hook("mcp.tool_invoked", "read", time.Second),
		hook("tool.invoked", "write", 0), hook("tool.failed", "write", time.Second),
		single,
	), false)
	if err != nil || len(r.OutsideConfig) != 2 {
		t.Fatalf("report: %+v, %v", r, err)
	}
	if row := r.OutsideConfig[1]; row.Agent == "junie_cli" || row.Calls != 2 || row.KnownOutcomes != 1 || row.Failures != 1 {
		t.Fatalf("hook calls: %+v", row.Stats)
	}
	if row := r.OutsideConfig[0]; row.Agent != "junie_cli" || row.Calls != 1 {
		t.Fatalf("single-record producer: %+v", row.Stats)
	}
}

// Codex's rollout output is text with no status: the outcome stays unknown.
func TestAuditTextResultIsNoOutcome(t *testing.T) {
	text := event("codex_cli", "mcp.tool_invoked", "1", "notes", "get", 0)
	text.GenAI.Tool.Call.Result = "MCP error -32603: private failure text"
	structured := event("codex_cli", "mcp.tool_invoked", "2", "notes", "get", 0)
	structured.GenAI.Tool.Call.Result = map[string]interface{}{"content": []interface{}{}}
	r, err := Scan(nil, "", cutoff, cutoff.Add(time.Minute), stream(text, structured), false)
	if err != nil || len(r.OutsideConfig) != 1 {
		t.Fatalf("report: %+v, %v", r, err)
	}
	if row := r.OutsideConfig[0]; row.Calls != 2 || row.KnownOutcomes != 1 || row.Failures != 0 {
		t.Fatalf("text result counted as an outcome: %+v", row.Stats)
	}
}

// A runtime's unreadable config withholds unused candidates for its own
// servers only.
func TestAuditIncompleteConfigIsPerAgent(t *testing.T) {
	config := []inventory.MCPServer{
		cfg("claude_code", "idle", "user.json", "/mcpServers/idle"),
		cfg("cursor", "idle", "mcp.json", "/mcpServers/idle"),
	}
	read := stream(
		event("claude_code", "mcp.tool_invoked", "1", "other", "get", 0),
		event("cursor", "mcp.tool_invoked", "2", "other", "get", 0),
	)
	coverage := &Coverage{}
	coverage.ConfigIncomplete("vscode")
	coverage.ConfigIncomplete("cursor")
	r, err := ScanWithCoverage(config, "", cutoff, cutoff.Add(time.Minute), read, ScanOptions{Unused: true}, coverage)
	if err != nil || len(r.Servers) != 1 || r.Servers[0].Agent != "claude_code" || r.Coverage.IncompleteConfigs != 2 {
		t.Fatalf("report: %+v, %v", r, err)
	}
}
