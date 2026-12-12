package mcpaudit

import (
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/dashboard"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/inventory"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
)

// The JSONL fixture uses the normalized shapes documented by the Claude/Codex
// emitters and the Cursor, Junie, Kiro, Goose, Crush, Auggie and Oh My Pi adapters.
// It is synthetic: it exercises the reader and join without relying on installations.
func TestRuntimeSpellingFixture(t *testing.T) {
	config := []inventory.MCPServer{
		cfg("claude", "github", "claude.json"),
		cfg("claude", "linear", "claude.json"),
		cfg("cursor", "database", "cursor.json"),
		cfg("codex_cli", "notes", "codex.toml"),
		cfg("junie_cli", "my", "junie.json"),
		cfg("junie_cli", "my_team", "junie.json"),
		cfg("junie_cli", "notes", "junie.json"),
		cfg("kiro", "files", "kiro.json"),
		cfg("goose", "search", "goose.yaml"),
		cfg("crush", "files", "crush.json"),
		cfg("auggie", "files", "auggie.json"),
		cfg("auggie", "bare", "auggie.json"),
	}
	read := func(fn func(schema.Event) error) error {
		return dashboard.StreamReports(filepath.Join("testdata", "runtime-spellings.jsonl"), fn)
	}
	r, err := Scan(config, "", cutoff, cutoff.Add(time.Hour), read, false)
	if err != nil {
		t.Fatal(err)
	}
	type flatTool struct {
		agent, server, tool, status string
		calls, failures             int
	}
	var tools []flatTool
	var uncertain []string
	for _, server := range r.Servers {
		if server.Status == "possibly used" {
			uncertain = append(uncertain, server.Agent+"/"+server.Name)
		}
		for _, tool := range server.Tools {
			tools = append(tools, flatTool{server.Agent, server.Name, tool.Name, tool.Status, tool.Calls, tool.Failures})
		}
	}
	want := []flatTool{
		{"auggie", "files", "read", "used", 1, 0},
		{"claude_code", "github", "get_issue", "used", 1, 0},
		{"claude_code", "github", "list_issues", "no observed calls", 0, 0},
		{"codex_cli", "notes", "get", "used", 1, 0},
		{"codex_cli", "notes", "list", "no observed calls", 0, 0},
		{"crush", "files", "read", "used", 1, 0},
		{"cursor", "database", "query", "used", 1, 1},
		{"goose", "search", "lookup", "used", 1, 0},
		{"junie_cli", "notes", "ping", "used", 1, 0},
		{"kiro", "files", "read/utf8", "used", 1, 0},
	}
	if !slices.Equal(tools, want) {
		t.Fatalf("normalized rows:\n got %+v\nwant %+v", tools, want)
	}
	if !slices.Equal(uncertain, []string{"auggie/bare", "junie_cli/my", "junie_cli/my_team"}) || r.UnattributedActivity != 2 {
		t.Fatalf("ambiguous rows=%v, unattributed=%d", uncertain, r.UnattributedActivity)
	}
	if len(r.OutsideConfig) != 1 || r.OutsideConfig[0].Name != "old" || r.OutsideConfig[0].Calls != 1 {
		t.Fatalf("outside config: %+v", r.OutsideConfig)
	}
	encoded, err := json.Marshal(r)
	if err != nil || strings.Contains(string(encoded), "must not appear") {
		t.Fatalf("report exposed fixture content or failed to marshal: %v", err)
	}
	unused, err := Scan(config, "", cutoff, cutoff.Add(time.Hour), read, true)
	if err != nil || len(unused.Servers) != 3 || len(unused.OutsideConfig) != 0 ||
		unused.Servers[0].Name != "github" || len(unused.Servers[0].Tools) != 1 || unused.Servers[0].Tools[0].Name != "list_issues" ||
		unused.Servers[1].Name != "linear" || len(unused.Servers[1].Tools) != 0 ||
		unused.Servers[2].Name != "notes" || len(unused.Servers[2].Tools) != 1 || unused.Servers[2].Tools[0].Name != "list" {
		t.Fatalf("unused report: %+v, %v", unused, err)
	}
}
