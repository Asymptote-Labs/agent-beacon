package mcpaudit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/dashboard"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/inventory"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

var cutoff = time.Date(2026, 6, 15, 0, 0, 0, 0, time.UTC)

func cfg(agent, name, path string, keys ...string) inventory.MCPServer {
	return inventory.MCPServer{Runtime: agent, ServerName: name, SourcePath: path, SourceKeys: keys}
}

func event(agent, action, id, server, tool string, offset time.Duration) schema.Event {
	e := schema.Event{Timestamp: cutoff.Add(offset).Format(time.RFC3339), Harness: schema.HarnessInfo{Name: agent}, Event: schema.EventInfo{Action: action}, Session: &schema.SessionInfo{ID: "session"}}
	if server != "" || tool != "" {
		e.MCP = &schema.MCPInfo{Server: server, Tool: tool}
	}
	if id != "" {
		e.GenAI = &schema.GenAIInfo{Tool: &asymptoteobserve.GenAIToolInfo{Call: &asymptoteobserve.GenAIToolCallInfo{ID: id, Arguments: "private arguments", Result: "private result"}}}
	}
	return e
}

func stream(events ...schema.Event) func(func(schema.Event) error) error {
	return func(fn func(schema.Event) error) error {
		for _, event := range events {
			if err := fn(event); err != nil {
				return err
			}
		}
		return nil
	}
}

func TestAuditStates(t *testing.T) {
	config := []inventory.MCPServer{
		cfg("claude_code", "GitHub", "user.json", "/mcpServers/GitHub"),
		cfg("claude_code", "GitHub", "project.json", "/servers/GitHub"),
		cfg("cursor", "github", "cursor.json", "/mcpServers/github"),
		cfg("codex_cli", "filesystem", "config.toml", "/mcp_servers/filesystem"),
		cfg("junie", "my", "junie.json", "/mcpServers/my"),
		cfg("junie", "my_team", "junie.json", "/mcpServers/my_team"),
	}
	events := stream(
		event("claude", "mcp.tool_invoked", "a", "", "mcp__github__search_issues", time.Minute),
		event("cursor", "session.started", "", "", "", 0),
		event("junie", "mcp.tool_invoked", "b", "", "my_team_search_issues", 0),
		event("claude", "tool.failed", "", "old", "fetch", 0),
	)
	full, err := Scan(config, "", cutoff, cutoff.Add(time.Hour), events, false)
	if err != nil {
		t.Fatal(err)
	}
	var states []string
	for _, s := range full.Servers {
		states = append(states, s.Status)
	}
	if !slices.Equal(states, []string{Used, NoTelemetry, NoCalls, PossiblyUsed, PossiblyUsed}) {
		// There are two Junie entries and the Claude config is merged, leaving five rows.
		t.Fatalf("states: %v", states)
	}
	if s := full.Servers[0]; len(s.Locations) != 2 || len(s.Tools) != 1 || s.Tools[0].Name != "search_issues" {
		t.Fatalf("server: %+v", s)
	}
	if s := full.OutsideConfig; len(s) != 1 || s[0].Calls != 0 || s[0].UnmatchedEvents != 1 || s[0].LastUsed == nil || s[0].FailureRate != nil {
		t.Fatalf("outside config: %+v", s)
	}
	if full.UnattributedActivity != 1 {
		t.Fatalf("unattributed: %d", full.UnattributedActivity)
	}
	unused, err := Scan(config, "", cutoff, cutoff.Add(time.Hour), events, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(unused.Servers) != 1 || unused.Servers[0].Agent != "cursor" || len(unused.OutsideConfig) != 0 {
		t.Fatalf("unused: %+v", unused)
	}
}

func TestCallState(t *testing.T) {
	observe := func(action, id string, offset time.Duration) schema.Event {
		return event("claude_code", action, id, "github", "get", offset)
	}
	measured := func(e schema.Event, duration int64) schema.Event { e.MCP.DurationMS = &duration; return e }
	events := stream(
		observe("tool.failed", "before", time.Minute), // appended before its pre-event
		observe("tool.invoked", "before", -time.Minute),
		observe("tool.invoked", "success", 0),
		measured(observe("tool.completed", "success", time.Minute), 100),
		measured(observe("tool.completed", "success", time.Minute), 100),
		measured(observe("tool.failed", "terminal-only", time.Minute), 350),
		measured(observe("tool.completed", "conflicted", time.Minute), 900),
		measured(observe("tool.failed", "conflicted", time.Minute), 200),
		observe("mcp.tool_invoked", "", time.Minute), observe("mcp.tool_invoked", "", time.Minute),
		observe("tool.failed", "", time.Minute),
	)
	r, err := Scan(nil, "", cutoff, cutoff.Add(time.Hour), events, false)
	if err != nil {
		t.Fatal(err)
	}
	s := r.OutsideConfig[0].Stats
	if s.Calls != 5 || s.KnownOutcomes != 2 || s.Failures != 1 || s.ConflictingOutcomes != 1 || s.UnmatchedEvents != 1 || s.DurationSamples != 2 || *s.P50MS != 100 || *s.P95MS != 350 {
		t.Fatalf("stats: %+v", s)
	}
	data, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "private") {
		t.Fatalf("output included payload: %s", data)
	}
}

func TestJunieRecordedSpellingWithUniqueConfig(t *testing.T) {
	// Junie's hook fixture keeps mcp.server empty and puts the whole suffix in mcp.tool.
	junie := event("junie", "mcp.tool_invoked", "call_mcp", "", "ijembedded_xdebug_control_session", 0)
	r, err := Scan([]inventory.MCPServer{cfg("junie", "ijembedded", "mcp.json")}, "", cutoff, cutoff, stream(junie), false)
	if err != nil {
		t.Fatal(err)
	}
	if s := r.Servers[0]; s.Calls != 1 || s.Tools[0].Name != "xdebug_control_session" {
		t.Fatalf("Junie: %+v", s)
	}
}

func TestExistingLocalLogFixture(t *testing.T) {
	log := filepath.Join("..", "dashboard", "testdata", "lens-e2e", "fixtures", "runtime.jsonl")
	config := []inventory.MCPServer{cfg("claude_code", "github", "config.json"), cfg("claude_code", "linear", "config.json")}
	r, err := Scan(config, "", cutoff, cutoff.Add(48*time.Hour), func(fn func(schema.Event) error) error { return dashboard.StreamEvents(log, fn) }, false)
	if err != nil {
		t.Fatal(err)
	}
	if s := r.Servers[0]; s.Calls != 4 || s.Failures != 1 || s.KnownOutcomes != 1 || s.P50MS != nil {
		t.Fatalf("GitHub: %+v", s)
	}
	if s := r.Servers[1]; s.Calls != 1 || s.Failures != 1 {
		t.Fatalf("Linear: %+v", s)
	}
	for _, s := range r.OutsideConfig {
		if s.Name == "filesystem" {
			t.Fatal("resources/read counted as an MCP tool call")
		}
	}
}

func TestAuditInventoryConfigLocations(t *testing.T) {
	home, cwd, other := t.TempDir(), t.TempDir(), t.TempDir()
	path := filepath.Join(home, ".claude.json")
	servers := map[string]any{"GitHub": map[string]any{"command": "test-server"}}
	config, err := json.Marshal(map[string]any{"mcpServers": servers, "projects": map[string]any{
		cwd: map[string]any{"mcpServers": servers}, other: map[string]any{"mcpServers": servers},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, config, 0600); err != nil {
		t.Fatal(err)
	}
	inv := inventory.Scan(inventory.Options{HomeDir: home, WorkingDir: cwd, Runtimes: []string{"claude_code"}})
	r, err := Scan(inv.MCPServers, cwd, cutoff, cutoff, stream(event("claude_code", "session.started", "", "", "", 0)), true)
	if err != nil {
		t.Fatal(err)
	}
	project := "/projects/" + strings.NewReplacer("~", "~0", "/", "~1").Replace(cwd) + "/mcpServers/GitHub"
	if len(r.Servers) != 1 || !slices.Equal(r.Servers[0].Locations, []Location{{path, "/mcpServers/GitHub"}, {path, project}}) {
		t.Fatalf("config paths: %+v", r.Servers)
	}
}
