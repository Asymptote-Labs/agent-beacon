package mcpaudit

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/inventory"
)

func TestAuditCodexSurfacesShareConfigButNotCallIdentity(t *testing.T) {
	config := []inventory.MCPServer{
		cfg("codex_cli", "notes", "config.toml", "/mcp_servers/notes"),
		cfg("codex_cli", "desktop_only", "config.toml", "/mcp_servers/desktop_only"),
		cfg("codex_cli", "idle", "config.toml", "/mcp_servers/idle"),
		cfg("codex_cli", "team_tools", "config.toml", "/mcp_servers/team_tools"),
	}
	catalog, err := ReadToolCatalog(strings.NewReader(`{"version":1,"servers":[{"agent":"codex_desktop","server":"desktop_only","tools":["get","search"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	read := stream(
		event("codex_cli", "tool.failed", "same-id", "notes", "get", 0),
		event("codex_desktop", "tool.completed", "same-id", "notes", "get", time.Second),
		event("codex_desktop", "mcp.tool_invoked", "desktop", "desktop_only", "get", time.Second),
		event("codex_desktop", "mcp.tool_listed", "", "desktop_only", "list", time.Second),
		event("codex_desktop", "mcp.tool_invoked", "ambiguous", "", "mcp_team_tools_lookup", time.Second),
	)
	r, err := ScanWithCoverage(config, "", cutoff, cutoff.Add(time.Minute), read, ScanOptions{Catalog: catalog}, &Coverage{})
	if err != nil || len(r.Servers) != 4 || len(r.OutsideConfig) != 0 || r.UnmatchedCatalogServers != 0 || r.UnattributedActivity != 1 {
		t.Fatalf("report: %+v, %v", r, err)
	}
	if row := r.Servers[0]; row.Agent != "codex_cli" || row.Name != "desktop_only" || row.Status != "used" || row.Calls != 1 || !row.HasToolCatalog || len(row.Tools) != 3 || row.Tools[1].Name != "list" || !row.Tools[1].Advertised {
		t.Fatalf("desktop-only config: %+v", row)
	}
	if row := r.Servers[2]; row.Name != "notes" || row.Calls != 2 || row.KnownOutcomes != 2 || row.Failures != 1 || row.ConflictingOutcomes != 0 {
		t.Fatalf("separate call identities merged: %+v", row)
	}
	if r.Servers[3].Name != "team_tools" || r.Servers[3].Status != "possibly used" {
		t.Fatalf("unattributed desktop call was ignored: %+v", r.Servers[3])
	}
	unused, err := Scan(config, "", cutoff, cutoff.Add(time.Minute), read, true)
	if err != nil || !slices.EqualFunc(unused.Servers, []string{"desktop_only", "idle"}, func(row Server, name string) bool { return row.Name == name }) ||
		unused.Servers[0].Status != "used" || len(unused.Servers[0].Tools) != 1 || unused.Servers[0].Tools[0].Name != "list" || unused.Servers[1].Status != "no observed calls" {
		t.Fatalf("unused report: %+v, %v", unused, err)
	}
}

func TestAuditCodexDesktopTelemetryCoversSharedConfig(t *testing.T) {
	config := []inventory.MCPServer{cfg("codex_cli", "idle", "config.toml")}
	read := stream(event("codex_desktop", "mcp.tool_invoked", "desktop", "another-server", "get", 0))
	r, err := Scan(config, "", cutoff, cutoff, read, true)
	if err != nil || len(r.Servers) != 1 || r.Servers[0].Name != "idle" || r.Servers[0].Status != "no observed calls" {
		t.Fatalf("desktop-only telemetry failed to cover shared config: %+v, %v", r, err)
	}
}
