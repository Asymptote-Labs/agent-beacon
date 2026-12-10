package mcpaudit

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/inventory"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
)

func TestAdvertisedToolsAreNotCallsOrProofOfCallCapture(t *testing.T) {
	config := []inventory.MCPServer{cfg("claude_code", "notes", "mcp.json")}
	listed := event("claude_code", "mcp.tool_listed", "", "notes", "search", 0)
	old := event("claude_code", "mcp.tool_listed", "", "notes", "retired_tool", -time.Hour)
	call := event("claude_code", "mcp.tool_invoked", "read", "notes", "read", 0)
	for _, tc := range []struct {
		name                       string
		events                     []schema.Event
		serverStatus, searchStatus string
		calls                      int
	}{
		{"advertisement only", []schema.Event{old, listed, listed}, "no MCP telemetry", "no MCP telemetry", 0},
		{"advertisement and call", []schema.Event{old, listed, call, listed}, "used", "no observed calls", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := Scan(config, "", cutoff, cutoff, stream(tc.events...), false)
			if err != nil || len(r.Servers) != 1 || r.ToolCoverage != "declared_and_observed" {
				t.Fatalf("report: %+v, %v", r, err)
			}
			row := r.Servers[0]
			if row.Status != tc.serverStatus || row.Calls != tc.calls || len(row.Tools) != 1+tc.calls {
				t.Fatalf("listing counted as activity or duplicated: %+v", row)
			}
			search := row.Tools[len(row.Tools)-1]
			if search.Name != "search" || search.Status != tc.searchStatus || !search.Advertised || search.InCatalog || search.LastUsed != nil || search.Calls != 0 {
				t.Fatalf("search: %+v", search)
			}
		})
	}
}

func TestCatalogToolEvidence(t *testing.T) {
	catalog, err := ReadToolCatalog(strings.NewReader(`{"version":1,"servers":[
		{"agent":"cursor","server":"notes","tools":["Read","Search"]},
		{"agent":"cursor","server":"removed","tools":["read"]},
		{"agent":"claude","server":"notes","tools":["unrelated"]}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	config := []inventory.MCPServer{cfg("cursor", "notes", "mcp.json")}
	start := event("cursor", "tool.invoked", "one", "notes", "", 0)
	finish := event("cursor", "tool.completed", "one", "notes", "mcp__notes__read", time.Minute)
	unknown := event("cursor", "mcp.tool_invoked", "two", "notes", "", time.Minute)
	outsideCatalog := event("cursor", "mcp.tool_invoked", "three", "notes", "write", time.Minute)
	removed := event("cursor", "mcp.tool_invoked", "four", "removed", "read", time.Minute)
	ambiguous := event("cursor", "mcp.tool_invoked", "five", "", "mcp_notes_search_all", time.Minute)
	for _, tc := range []struct {
		name         string
		events       []schema.Event
		coverage     Coverage
		searchStatus string
		staleCount   int
	}{
		{name: "linked server-only start does not hide known tool", events: []schema.Event{finish, start, removed}, searchStatus: "no observed calls"},
		{name: "unlinked server-only event", events: []schema.Event{start, finish, unknown}, searchStatus: "possibly used"},
		{name: "ambiguous spelling could be search", events: []schema.Event{start, finish, ambiguous}, searchStatus: "possibly used"},
		{name: "catalog missing an observed tool", events: []schema.Event{start, finish, outsideCatalog}, searchStatus: "incomplete coverage", staleCount: 1},
		{name: "malformed log", events: []schema.Event{start, finish}, coverage: Coverage{SkippedLogRecords: 1}, searchStatus: "incomplete coverage"},
		{name: "no MCP observations", searchStatus: "no MCP telemetry"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := ScanWithCoverage(config, "", cutoff, cutoff.Add(time.Hour), stream(tc.events...), ScanOptions{Catalog: catalog}, &tc.coverage)
			if err != nil || len(r.Servers) != 1 || r.ToolCoverage != "declared_and_observed" || r.UnmatchedCatalogServers != 2 || r.StaleCatalogServers != tc.staleCount {
				t.Fatalf("report: %+v, %v", r, err)
			}
			row := r.Servers[0]
			if !row.HasToolCatalog || len(row.Tools) != 2+tc.staleCount || row.Tools[0].Name != "read" || row.Tools[1].Name != "search" || row.Tools[1].Status != tc.searchStatus || row.Tools[1].LastUsed != nil {
				t.Fatalf("tool rows: %+v", row.Tools)
			}
			if len(tc.events) > 0 && (row.Status != "used" || row.Tools[0].Status != "used" || row.Tools[0].Calls != 1 || row.Tools[0].KnownOutcomes != 1) {
				t.Fatalf("observed call was lost: %+v", row)
			}
			if len(r.OutsideConfig) > 0 && (len(r.OutsideConfig) != 1 || r.OutsideConfig[0].HasToolCatalog || r.OutsideConfig[0].Name != "removed") {
				t.Fatalf("stale catalog resurrected config: %+v", r.OutsideConfig)
			}
			filtered, err := ScanWithCoverage(config, "", cutoff, cutoff.Add(time.Hour), stream(tc.events...), ScanOptions{Catalog: catalog, Unused: true}, &tc.coverage)
			if err != nil || len(filtered.OutsideConfig) != 0 {
				t.Fatalf("filtered: %+v, %v", filtered, err)
			}
			if tc.searchStatus != "no observed calls" {
				if len(filtered.Servers) != 0 {
					t.Fatalf("unsupported unused claim: %+v", filtered.Servers)
				}
				return
			}
			if len(filtered.Servers) != 1 || !slices.EqualFunc(filtered.Servers[0].Tools, []string{"search"}, func(tool Tool, name string) bool { return tool.Name == name && tool.Status == "no observed calls" }) {
				t.Fatalf("unused search tool lost under used parent: %+v", filtered.Servers)
			}
		})
	}
}
