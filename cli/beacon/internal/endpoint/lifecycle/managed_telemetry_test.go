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
		{endpointconfig.Config{}, endpointconfig.RuntimeTelemetryManaged},
		{endpointconfig.Config{RuntimeTelemetry: " User "}, endpointconfig.RuntimeTelemetryUser},
		{endpointconfig.Config{RuntimeTelemetry: "pinned"}, endpointconfig.RuntimeTelemetryManaged},
		// A user-mode endpoint can write only its own person's settings.
		{endpointconfig.Config{UserMode: true}, endpointconfig.RuntimeTelemetryUser},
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

// A system endpoint pins both runtimes to its collector's port by default, takes Beacon's settings
// out when the administrator chooses "user", and an uninstall takes them out too. A user-mode
// endpoint never touches the administrator files.
func TestManagedTelemetryFollowsTheEndpointSetting(t *testing.T) {
	paths := managedTelemetryTestPaths(t)
	system := endpointconfig.Config{Collector: endpointconfig.Collector{GRPCPort: 14317}}

	if got := reconcileManagedTelemetry(endpointconfig.Config{UserMode: true, Collector: system.Collector}); got != nil {
		t.Fatalf("user-mode reconcile = %+v, want nothing", got)
	}
	if _, err := os.Stat(paths.ClaudeDropIn()); !os.IsNotExist(err) {
		t.Fatalf("user-mode endpoint wrote the managed drop-in: %v", err)
	}

	for _, r := range reconcileManagedTelemetry(system) {
		if r.State != managedtelemetry.StateWritten {
			t.Fatalf("system reconcile = %+v, want written", r)
		}
	}
	status := managedTelemetryStatusFor(system)
	if status == nil || status.Mode != endpointconfig.RuntimeTelemetryManaged || len(status.Runtimes) != 2 {
		t.Fatalf("status = %+v", status)
	}
	for _, r := range status.Runtimes {
		if r.State != managedtelemetry.StateCurrent {
			t.Fatalf("status = %+v, want current for port 14317", status.Runtimes)
		}
	}

	optOut := system
	optOut.RuntimeTelemetry = endpointconfig.RuntimeTelemetryUser
	for _, r := range reconcileManagedTelemetry(optOut) {
		if r.State != managedtelemetry.StateRemoved {
			t.Fatalf("reconcile with runtime_telemetry=user = %+v, want removed", r)
		}
	}
	if st := managedTelemetryStatusFor(optOut); st.Mode != endpointconfig.RuntimeTelemetryUser || len(st.Runtimes) != 0 {
		t.Fatalf("status with runtime_telemetry=user = %+v", st)
	}

	reconcileManagedTelemetry(system)
	if err := removeManagedTelemetry(); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{paths.ClaudeDropIn(), paths.CodexRequirements} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("%s left after uninstall: %v", path, err)
		}
	}
}
