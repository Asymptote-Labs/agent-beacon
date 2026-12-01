package lifecycle

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/textscan"
)

// An install that cannot write the rules store's excerpt plan still installs, and says why the
// plan was not written; one that can says nothing.
func TestInstallReportsAnExcerptPlanItCannotWrite(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("install preflight is macOS-only")
	}
	home := t.TempDir()
	testenv.SetHome(t, home)
	collectorPath := filepath.Join(home, "bin", "beacon-otelcol")
	if err := os.MkdirAll(filepath.Dir(collectorPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(collectorPath, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	installFakeInventoryJob(t, true)
	install := func() InstallResult {
		t.Helper()
		result, err := Install(InstallOptions{
			UserMode:      true,
			LogPath:       filepath.Join(home, ".beacon", "endpoint", "logs", "runtime.jsonl"),
			Harnesses:     []string{},
			GRPCPort:      freePort(t),
			HTTPPort:      freePort(t),
			CollectorPath: collectorPath,
			StartService:  false,
		})
		if err != nil {
			t.Fatalf("Install: %v", err)
		}
		return result
	}
	// A directory where the plan goes: no plan can be written there.
	plan := textscan.PlanPath(filepath.Join(endpointconfig.BaseDir(true), "rules"))
	if err := os.MkdirAll(filepath.Join(plan, "in-the-way"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := install().ExcerptPlanError; !strings.Contains(got, plan) || strings.Count(got, "excerpt plan") != 1 {
		t.Fatalf("ExcerptPlanError = %q, want why %s was not written", got, plan)
	}
	if err := os.RemoveAll(plan); err != nil {
		t.Fatal(err)
	}
	if got := install().ExcerptPlanError; got != "" {
		t.Fatalf("ExcerptPlanError = %q after a plan was written", got)
	}
	if _, err := textscan.ReadPlanFile(plan); err != nil {
		t.Fatalf("the install wrote no usable plan: %v", err)
	}
}
