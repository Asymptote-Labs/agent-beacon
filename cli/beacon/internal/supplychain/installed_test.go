package supplychain

import (
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/inventory"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/launchpkg"
)

func server(runtime, name string, def map[string]interface{}, registries launchpkg.Registries) inventory.MCPServer {
	s := inventory.MCPServer{Runtime: runtime, ServerName: name, SourceScope: "user", Launch: def}
	if p, ok := launchpkg.Resolve(def, nil, registries); ok {
		s.RecordPackage(p)
	}
	return s
}

func TestServerPackages(t *testing.T) {
	args := func(a ...interface{}) map[string]interface{} {
		return map[string]interface{}{"command": a[0], "args": a[1:]}
	}
	res := inventory.Result{MCPServers: []inventory.MCPServer{
		server("claude_code", "pw", args("npx", "-y", "@playwright/mcp@0.0.41"), launchpkg.Registries{}),
		server("cursor", "playwright", args("npx", "@playwright/mcp@0.0.41"), launchpkg.Registries{}),
		server("codex", "pw-latest", args("npx", "@playwright/mcp@latest"), launchpkg.Registries{}),
		server("codex", "fetch", args("uvx", "mcp-server-fetch==2025.4.7"), launchpkg.Registries{}),
		server("codex", "time", args("uvx", "mcp_server_time"), launchpkg.Registries{}),
		server("claude_code", "billing", args("npx", "--registry=https://npm.acme.internal", "@acme/billing@1.0.0"), launchpkg.Registries{}),
		server("claude_code", "script", args("node", "/srv/server.js"), launchpkg.Registries{}),
	}}
	got := ServerPackages(res)
	want := []struct {
		purl  string
		spec  string
		exact bool
		found int
	}{
		{"pkg:npm/%40playwright/mcp", "@playwright/mcp@latest", false, 1},
		{"pkg:npm/%40playwright/mcp@0.0.41", "@playwright/mcp@0.0.41", true, 2},
		{"pkg:pypi/mcp-server-fetch@2025.4.7", "mcp-server-fetch==2025.4.7", true, 1},
		{"pkg:pypi/mcp-server-time", "mcp_server_time", false, 1},
	}
	if len(got) != len(want) {
		t.Fatalf("packages = %+v", got)
	}
	for i, w := range want {
		g := got[i]
		if g.PURL != w.purl || g.Spec != w.spec || g.Exact != w.exact || len(g.FoundIn) != w.found {
			t.Errorf("package %d = %+v, want %+v", i, g, w)
		}
	}
	if got[1].FoundIn[0].Runtime != "claude_code" || got[1].FoundIn[1].Runtime != "cursor" {
		t.Errorf("found in = %+v, want sorted by runtime", got[1].FoundIn)
	}
}
