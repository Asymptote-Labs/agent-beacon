package mcpaudit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/dashboard"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/inventory"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

func TestAuditCallOrderingAndAccountIsolation(t *testing.T) {
	call := event("codex_cli", "tool.invoked", "same", "github", "get", time.Hour)
	call.User.UID = "1001"
	result := call
	result.Event.Action = "mcp.tool_invoked"
	result.Timestamp = cutoff.Add(time.Hour).In(time.FixedZone("east", 3600)).Format(time.RFC3339)
	failure := false
	var zero int64
	result.MCP = &schema.MCPInfo{Server: "github", Tool: "get", Success: &failure, DurationMS: &zero}
	other := call
	other.User.UID = "1002"
	other.Event.Action = "tool.completed"
	var previous string
	for _, records := range [][]schema.Event{{call, result, other}, {other, result, call}, {result, call, other}} {
		r, err := Scan(nil, "", cutoff, cutoff.Add(time.Hour), stream(records...), false)
		if err != nil || len(r.OutsideConfig) != 1 {
			t.Fatalf("report: %+v, %v", r, err)
		}
		s := r.OutsideConfig[0].Stats
		if s.Calls != 2 || s.KnownOutcomes != 2 || s.Failures != 1 || s.DurationSamples != 1 || *s.P50MS != 0 {
			t.Fatalf("stats: %+v", s)
		}
		data, err := json.Marshal(r)
		if err != nil || (previous != "" && previous != string(data)) {
			t.Fatalf("report changed with order: %s, %v", data, err)
		}
		previous = string(data)
	}
}

func TestAuditBudgetFailsWithoutPartialReport(t *testing.T) {
	e := event("cursor", "mcp.tool_invoked", "call", "github", "get", 0)
	r, err := Scan(nil, "", cutoff, cutoff, func(fn func(schema.Event) error) error {
		for i := 0; i <= maxActivityRecords; i++ {
			if err := fn(e); err != nil {
				return err
			}
		}
		return nil
	}, false)
	if err != errAuditBudget || len(r.Servers) != 0 || len(r.OutsideConfig) != 0 {
		t.Fatalf("budget: %+v, %v", r, err)
	}
}

func BenchmarkAuditRotatedLogs(b *testing.B) {
	path := filepath.Join(b.TempDir(), "runtime.jsonl")
	for i, name := range []string{path + ".1", path} {
		file, err := os.Create(name)
		if err != nil {
			b.Fatal(err)
		}
		encoder := json.NewEncoder(file)
		for j := range 5000 {
			e := event("cursor", "mcp.tool_invoked", strconv.Itoa(i*5000+j), "github", "get", 0)
			if err := encoder.Encode(e); err != nil {
				file.Close()
				b.Fatal(err)
			}
		}
		if err := file.Close(); err != nil {
			b.Fatal(err)
		}
	}
	b.ReportAllocs()
	for b.Loop() {
		r, err := Scan(nil, "", cutoff, cutoff, func(fn func(schema.Event) error) error { return dashboard.StreamReports(path, fn) }, false)
		if err != nil || len(r.OutsideConfig) != 1 || r.OutsideConfig[0].Calls != 10_000 {
			b.Fatalf("unexpected audit: %+v, %v", r, err)
		}
	}
}

func BenchmarkAuditAggregation(b *testing.B) {
	events := make([]schema.Event, 10_000)
	for i := range events {
		events[i] = event("cursor", "mcp.tool_invoked", strconv.Itoa(i), "github", "get", 0)
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := Scan(nil, "", cutoff, cutoff, stream(events...), false); err != nil {
			b.Fatal(err)
		}
	}
}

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
		e.GenAI = &schema.GenAIInfo{Tool: &asymptoteobserve.GenAIToolInfo{Call: &asymptoteobserve.GenAIToolCallInfo{ID: id, Arguments: "private arguments"}}}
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
	if !slices.Equal(states, []string{Used, NoTelemetry, NoTelemetry, PossiblyUsed, PossiblyUsed}) {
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
	if len(unused.Servers) != 0 || len(unused.OutsideConfig) != 0 {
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
	config := []inventory.MCPServer{cfg("junie", "ijembedded", "mcp.json")}
	for _, tc := range []struct{ raw, status string }{
		{"ijembedded_ping", Used},
		{"ijembedded_xdebug_control_session", PossiblyUsed},
		{"mcp_ijembedded_ping", Used},
	} {
		e := event("junie", "mcp.tool_invoked", "call_mcp", "", tc.raw, 0)
		r, err := Scan(config, "", cutoff, cutoff, stream(e), false)
		if err != nil || len(r.Servers) != 1 || r.Servers[0].Status != tc.status {
			t.Fatalf("Junie %q: %+v, %v", tc.raw, r, err)
		}
	}
}

func TestExistingLocalLogFixture(t *testing.T) {
	log := filepath.Join("..", "dashboard", "testdata", "lens-e2e", "fixtures", "runtime.jsonl")
	config := []inventory.MCPServer{cfg("claude_code", "github", "config.json"), cfg("claude_code", "linear", "config.json")}
	r, err := Scan(config, "", cutoff, cutoff.Add(48*time.Hour), func(fn func(schema.Event) error) error { return dashboard.StreamReports(log, fn) }, false)
	if err != nil {
		t.Fatal(err)
	}
	if s := r.Servers[0]; s.Calls != 4 || s.Failures != 2 || s.KnownOutcomes != 4 || s.FailureRate == nil || *s.FailureRate != 0.5 || s.P50MS != nil {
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
	r, err := Scan(inv.MCPServers, cwd, cutoff, cutoff, stream(event("claude_code", "mcp.tool_invoked", "", "other-server", "ping", 0)), true)
	if err != nil {
		t.Fatal(err)
	}
	project := "/projects/" + strings.NewReplacer("~", "~0", "/", "~1").Replace(cwd) + "/mcpServers/GitHub"
	if len(r.Servers) != 1 || !slices.Equal(r.Servers[0].Locations, []Location{{path, "/mcpServers/GitHub"}, {path, project}}) {
		t.Fatalf("config paths: %+v", r.Servers)
	}
}
