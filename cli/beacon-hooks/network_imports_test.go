package main

import (
	"os/exec"
	"strings"
	"testing"
)

// TestHooksStayOffTheNetwork holds the hook adapter to Beacon's local-only posture: a hook runs inside
// an agent's tool call and must never make a network request. Only the cloud-sandbox shuttle, which
// runs solely under BEACON_ORIGIN=cloud, may speak HTTP; the local ingest client uses Unix sockets and
// named pipes. A new importer of an HTTP or RPC stack, a telemetry SDK or the Intel client fails here.
func TestHooksStayOffTheNetwork(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go tool not on PATH")
	}
	out, err := exec.Command("go", "list", "-deps", "-f", "{{.ImportPath}} {{join .Imports \" \"}}", "./...").CombinedOutput()
	if err != nil {
		t.Fatalf("go list: %v\n%s", err, out)
	}
	const module = "github.com/asymptote-labs/agent-beacon/"
	mayUseHTTP := map[string]bool{
		module + "cli/beacon-hooks/internal/cloudshuttle": true,
	}
	forbidden := []string{"net/http", "net/rpc", "net/smtp", "github.com/posthog/", "google.golang.org/grpc", module + "pkg/asymptoteobserve/intelapi"}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || !strings.HasPrefix(fields[0], module) {
			continue
		}
		pkg := fields[0]
		for _, imp := range fields[1:] {
			for _, f := range forbidden {
				if imp == f || (strings.HasSuffix(f, "/") && strings.HasPrefix(imp, f)) {
					if f == "net/http" && mayUseHTTP[pkg] {
						continue
					}
					t.Errorf("%s imports %s: hooks never touch the network (only the cloud shuttle may use net/http)", pkg, imp)
				}
			}
		}
	}
}
