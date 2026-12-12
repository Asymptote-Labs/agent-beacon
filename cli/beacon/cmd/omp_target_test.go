package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	endpointhooks "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/hooks"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
)

// The wiring test. A harness the target table advertises but the install switch has no case for
// falls through to `unsupported hook harness`, so this is what catches a runtime added to the table
// and nowhere else -- the way a half-added integration ships.
func TestInstallEndpointHookTargetHandlesOmp(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	for _, name := range []string{"PI_CODING_AGENT_DIR", "PI_CONFIG_DIR", "OMP_PROFILE", "PI_PROFILE"} {
		t.Setenv(name, "")
	}

	previousLevel := endpointOpts.hookLevel
	endpointOpts.hookLevel = string(endpointhooks.LevelUser)
	t.Cleanup(func() { endpointOpts.hookLevel = previousLevel })

	cfg := endpointconfig.Config{
		LogPath:  filepath.Join(t.TempDir(), "runtime.jsonl"),
		UserMode: true,
	}

	if err := installEndpointHookTarget("omp", cfg); err != nil {
		t.Fatalf("installEndpointHookTarget(omp) returned error: %v", err)
	}

	path := filepath.Join(home, ".omp", "agent", "extensions", "beacon.ts")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("the install wrote no extension at %s: %v", path, err)
	}
	if !strings.Contains(string(data), endpointhooks.OmpManagedExtensionMarker) {
		t.Fatal("the installed extension carries no Beacon marker")
	}
	// The invocation has to name Oh My Pi's own mapper. `pi-event` here would attribute every Oh My
	// Pi session to Pi, which is the failure the separate harness name exists to prevent.
	if !strings.Contains(string(data), `"omp-event"`) {
		t.Fatalf("the installed extension does not invoke omp-event:\n%s", data)
	}
	if strings.Contains(string(data), `"pi-event"`) {
		t.Fatal("the installed Oh My Pi extension invokes Pi's mapper")
	}

	// Installing Oh My Pi must not touch Pi's directory.
	if _, err := os.Stat(filepath.Join(home, ".pi")); !os.IsNotExist(err) {
		t.Fatalf("installing Oh My Pi created a Pi extension directory: %v", err)
	}

	// And the same command removes it again.
	if err := uninstallEndpointHookTarget("omp", cfg); err != nil {
		t.Fatalf("uninstallEndpointHookTarget(omp) returned error: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("the extension survived uninstall: %v", err)
	}
}

// An extension an earlier Beacon wrote forwards a device's re-report of a call, which this version's
// writer no longer drops. It stays installed so repair (and the post-upgrade repair-installed, which
// reinstalls every installed target) rewrites it, but `hooks status` and the inventory row must say
// it needs a reinstall rather than report it as configured, and the reinstall must replace it.
func TestOutdatedOmpExtensionIsReportedAsNeedingReinstallAndRepairReplacesIt(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	for _, name := range []string{"PI_CODING_AGENT_DIR", "PI_CONFIG_DIR", "OMP_PROFILE", "PI_PROFILE"} {
		t.Setenv(name, "")
	}
	t.Chdir(t.TempDir())
	origOpts := endpointOpts
	t.Cleanup(func() { endpointOpts = origOpts })
	endpointOpts.hookLevel = "user"
	endpointOpts.hookHarnesses = "omp"
	endpointOpts.allTargets = false
	endpointOpts.jsonOutput = false
	endpointOpts.userMode = true
	endpointOpts.systemMode = false
	endpointOpts.logPath = ""

	cfg := loadOrDefaultConfig()
	if err := installEndpointHookTarget("omp", cfg); err != nil {
		t.Fatalf("install omp: %v", err)
	}
	path := filepath.Join(home, ".omp", "agent", "extensions", "beacon.ts")
	current, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// What an earlier Beacon installed: the same extension under the v1 marker.
	const v1 = "beacon-managed-omp-extension:v1"
	writeTestFile(t, path, strings.Replace(string(current), endpointhooks.OmpManagedExtensionMarker, v1, 1))
	want := endpointhooks.OmpOutdatedExtensionMessage(endpointhooks.LevelUser)

	out, err := captureStdout(t, func() error { return runEndpointHooksStatus(nil, nil) })
	if err != nil {
		t.Fatalf("hooks status: %v", err)
	}
	if !strings.Contains(out, "Oh My Pi extension: installed=true needs_reinstall=true path="+path+"\n"+want+"\n") {
		t.Fatalf("hooks status output = %q, want the needs_reinstall line and %q", out, want)
	}

	// Installed is what repair selects targets on, so the stale file is among the ones it rewrites.
	row := hookStatusesWithConfig([]string{"omp"}, cfg)["omp"]
	if !row.Installed || row.Status != "needs_reinstall" || row.Message != want {
		t.Fatalf("inventory row = %#v, want installed, needs_reinstall and %q", row, want)
	}

	if err := installEndpointHookTarget("omp", cfg); err != nil {
		t.Fatalf("reinstall over the v1 extension: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), v1) || !strings.Contains(string(data), endpointhooks.OmpManagedExtensionMarker) {
		t.Fatalf("reinstall did not replace the v1 extension with the %s one", endpointhooks.OmpManagedExtensionMarker)
	}
	if row := hookStatusesWithConfig([]string{"omp"}, cfg)["omp"]; !row.Installed || row.Status != "configured" {
		t.Fatalf("inventory row after reinstall = %#v, want configured", row)
	}
}
