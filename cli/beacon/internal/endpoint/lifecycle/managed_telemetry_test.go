package lifecycle

import (
	"os"
	"path/filepath"
	"testing"

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/managedtelemetry"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
)

// Whether the runtimes' telemetry is pinned is an administrator's choice: a package upgrade that
// rebuilt config.json without it would pin what they chose to leave to each person.
func TestBuildConfigKeepsTheRuntimeTelemetrySetting(t *testing.T) {
	testenv.SetHome(t, t.TempDir())
	writeInventoryConfig(t, true, `{"user_mode":true,"log_path":"/tmp/runtime.jsonl","runtime_telemetry":"user"}`)
	if cfg := buildConfig(InstallOptions{UserMode: true}); cfg.RuntimeTelemetry != endpointconfig.RuntimeTelemetryUser {
		t.Fatalf("RuntimeTelemetry = %q, want the existing setting carried over", cfg.RuntimeTelemetry)
	}
	if cfg := buildConfig(InstallOptions{UserMode: true, RuntimeTelemetry: "managed"}); cfg.RuntimeTelemetry != endpointconfig.RuntimeTelemetryManaged {
		t.Fatalf("RuntimeTelemetry = %q, want the explicit option to win", cfg.RuntimeTelemetry)
	}
	writeInventoryConfig(t, true, `{"user_mode":true,"log_path":"/tmp/runtime.jsonl","runtime_telemetry":"pinned"}`)
	if cfg := buildConfig(InstallOptions{UserMode: true}); cfg.RuntimeTelemetry != "" {
		t.Fatalf("RuntimeTelemetry = %q, want an unrecognized value dropped", cfg.RuntimeTelemetry)
	}
}

func TestRuntimeTelemetryMode(t *testing.T) {
	for _, tc := range []struct {
		cfg  endpointconfig.Config
		want string
	}{
		// Opt-in: nothing is pinned that the administrator did not ask for.
		{endpointconfig.Config{}, endpointconfig.RuntimeTelemetryUser},
		{endpointconfig.Config{RuntimeTelemetry: " Managed "}, endpointconfig.RuntimeTelemetryManaged},
		{endpointconfig.Config{RuntimeTelemetry: "pinned"}, endpointconfig.RuntimeTelemetryUser},
		// A user-mode endpoint can write only its own person's settings.
		{endpointconfig.Config{UserMode: true, RuntimeTelemetry: "managed"}, endpointconfig.RuntimeTelemetryUser},
	} {
		if got := tc.cfg.RuntimeTelemetryMode(); got != tc.want {
			t.Fatalf("%+v: RuntimeTelemetryMode = %q, want %q", tc.cfg, got, tc.want)
		}
	}
}

func managedTelemetryTestPaths(t *testing.T) managedtelemetry.Paths {
	t.Helper()
	dir := t.TempDir()
	paths := managedtelemetry.Paths{
		ClaudeDir:         filepath.Join(dir, "claude-code"),
		CodexRequirements: filepath.Join(dir, "codex", "requirements.toml"),
	}
	t.Cleanup(managedtelemetry.ReplaceDefaultPathsForTests(paths, true))
	return paths
}

func assertManagedTelemetryFilesAbsent(t *testing.T, paths managedtelemetry.Paths, why string) {
	t.Helper()
	for _, path := range []string{paths.ClaudeDropIn(), paths.CodexRequirements} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("%s: %s exists (%v)", why, path, err)
		}
	}
}

// A system endpoint leaves the administrator files alone by default, pins its collector's port when
// the administrator opts in, takes Beacon's settings out again when they opt out or turn off the
// per-person setup, and an uninstall takes them out too. A user-mode endpoint never touches the
// administrator files, and its status names what a system endpoint pinned.
func TestManagedTelemetryFollowsTheEndpointSetting(t *testing.T) {
	paths := managedTelemetryTestPaths(t)
	defaults := endpointconfig.Config{Collector: endpointconfig.Collector{GRPCPort: 14317}}
	user := endpointconfig.Config{UserMode: true, RuntimeTelemetry: "managed", Collector: defaults.Collector}

	if got := ReconcileManagedTelemetry(user); got != nil {
		t.Fatalf("user-mode reconcile = %+v, want nothing", got)
	}
	for _, r := range ReconcileManagedTelemetry(defaults) {
		if r.State != managedtelemetry.StateAbsent {
			t.Fatalf("default reconcile = %+v, want nothing written", r)
		}
	}
	assertManagedTelemetryFilesAbsent(t, paths, "default install")
	if st := managedTelemetryStatusFor(defaults); st.Mode != endpointconfig.RuntimeTelemetryUser || len(st.Runtimes) != 0 {
		t.Fatalf("default status = %+v", st)
	}
	if st := managedTelemetryStatusFor(user); st != nil {
		t.Fatalf("user-mode status with nothing pinned = %+v, want nil", st)
	}

	managed := defaults
	managed.RuntimeTelemetry = endpointconfig.RuntimeTelemetryManaged
	for _, r := range ReconcileManagedTelemetry(managed) {
		if r.State != managedtelemetry.StateWritten {
			t.Fatalf("opted-in reconcile = %+v, want written", r)
		}
	}
	status := managedTelemetryStatusFor(managed)
	if status == nil || status.Mode != endpointconfig.RuntimeTelemetryManaged || len(status.Runtimes) != 2 {
		t.Fatalf("status = %+v", status)
	}
	for _, r := range status.Runtimes {
		if r.State != managedtelemetry.StateCurrent {
			t.Fatalf("status = %+v, want current for port 14317", status.Runtimes)
		}
	}
	if st := managedTelemetryStatusFor(user); st == nil || len(st.PinnedBySystem) != 2 {
		t.Fatalf("user-mode status beside a pinning system endpoint = %+v, want both runtimes named", st)
	}

	// The administrator chose not to set up any runtime for people: none is pinned either.
	off := managed
	off.UserHooks = endpointconfig.UserHooksOff
	for _, r := range ReconcileManagedTelemetry(off) {
		if r.State != managedtelemetry.StateRemoved {
			t.Fatalf("reconcile with user_hooks off = %+v, want removed", r)
		}
	}
	if st := managedTelemetryStatusFor(off); len(st.Runtimes) != 0 {
		t.Fatalf("status with user_hooks off = %+v, want no runtime", st)
	}

	ReconcileManagedTelemetry(managed)
	for _, r := range ReconcileManagedTelemetry(defaults) {
		if r.State != managedtelemetry.StateRemoved {
			t.Fatalf("reconcile after opting out = %+v, want removed", r)
		}
	}
	assertManagedTelemetryFilesAbsent(t, paths, "opt-out")

	ReconcileManagedTelemetry(managed)
	if err := removeManagedTelemetry(); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{paths.ClaudeDropIn(), paths.CodexRequirements} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("%s left after uninstall: %v", path, err)
		}
	}
}
