package lifecycle

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
)

// standInForRoot makes checkSystemProgram refuse every program but allowed, as root would refuse a
// Homebrew beacon, and points the package's beacon at system.
func standInForRoot(t *testing.T, system string, allowed ...string) {
	t.Helper()
	oldCheck, oldSystem := checkSystemProgram, systemBeaconPath
	t.Cleanup(func() { checkSystemProgram, systemBeaconPath = oldCheck, oldSystem })
	checkSystemProgram = func(_ bool, program string) error {
		for _, ok := range allowed {
			if program == ok {
				return nil
			}
		}
		return errors.New(program + " would run as root, but another account could replace it")
	}
	systemBeaconPath = func() string { return system }
}

// A system job runs as root: when root may not run this beacon (a Homebrew one first on sudo's
// PATH), the job runs the package's beacon if it is installed.
func TestSystemJobsRunThePackagesBeaconWhenRootMayNotRunThisOne(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	this := stableProgramPath(exe)
	system := filepath.Join(t.TempDir(), "beacon")
	if err := os.WriteFile(system, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	standInForRoot(t, system, system)
	if got := DefaultInventoryJobProgram(false); got != system {
		t.Fatalf("system job program = %s, want the package's %s", got, system)
	}
	if got := DefaultInventoryJobProgram(true); got != this {
		t.Fatalf("user job program = %s, want this beacon %s", got, this)
	}

	// Without the package's beacon there is nothing better: the job keeps this one, which
	// WriteUnit and repair then refuse.
	standInForRoot(t, filepath.Join(t.TempDir(), "missing", "beacon"))
	if got := DefaultInventoryJobProgram(false); got != this {
		t.Fatalf("system job program = %s, want this beacon %s", got, this)
	}

	// A beacon root may run is kept, whatever the package has.
	standInForRoot(t, system, this, system)
	if got := DefaultInventoryJobProgram(false); got != this {
		t.Fatalf("system job program = %s, want this beacon %s", got, this)
	}
}

// Repair's teardown removes the scheduled jobs, which the install writes again only for a program
// root may run, so a repair that could not put them back is refused before anything is removed.
func TestRepairRefusesAJobProgramRootMayNotRunBeforeTearingDown(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("install preflight is macOS-only")
	}
	testenv.RequirePOSIXExecutableFixtures(t)
	home := t.TempDir()
	testenv.SetHome(t, home)
	logPath := filepath.Join(home, ".beacon", "endpoint", "logs", "runtime.jsonl")
	collector := filepath.Join(home, "bin", "beacon-otelcol")
	if err := os.MkdirAll(filepath.Dir(collector), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(collector, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	opts := InstallOptions{
		UserMode:      true,
		LogPath:       logPath,
		Harnesses:     []string{},
		GRPCPort:      freePort(t),
		HTTPPort:      freePort(t),
		CollectorPath: collector,
		StartService:  false,
	}
	if _, err := Install(opts); err != nil {
		t.Fatalf("Install: %v", err)
	}
	cfg := endpointconfig.Default(true, logPath)
	installed := []string{endpointconfig.ConfigPath(true), cfg.Collector.ConfigPath, manifestPath(true)}

	standInForRoot(t, filepath.Join(t.TempDir(), "missing", "beacon"))
	if _, err := Repair(opts); err == nil || !strings.Contains(err.Error(), "would run as root") {
		t.Fatalf("Repair error = %v, want the job program refused", err)
	}
	for _, path := range installed {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("a refused repair removed %s: %v", path, err)
		}
	}
}
