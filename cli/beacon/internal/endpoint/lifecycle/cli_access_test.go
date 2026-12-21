package lifecycle

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/cliaccess"
	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
)

func TestCLIAccessMode(t *testing.T) {
	for _, tc := range []struct {
		cfg  endpointconfig.Config
		want string
	}{
		// Opt-in: nothing is taken away that the administrator did not ask for.
		{endpointconfig.Config{}, endpointconfig.CLIAccessShared},
		{endpointconfig.Config{CLIAccess: " Restricted "}, endpointconfig.CLIAccessRestricted},
		{endpointconfig.Config{CLIAccess: "root-only"}, endpointconfig.CLIAccessShared},
		// A user-mode endpoint's CLI is its person's own.
		{endpointconfig.Config{UserMode: true, CLIAccess: "restricted"}, endpointconfig.CLIAccessShared},
	} {
		if got := tc.cfg.CLIAccessMode(); got != tc.want {
			t.Fatalf("%+v: CLIAccessMode = %q, want %q", tc.cfg, got, tc.want)
		}
	}
}

// Who may run the CLI is an administrator's choice: a package upgrade that rebuilt config.json
// without it would open a CLI they restricted.
func TestBuildConfigKeepsTheCLIAccessSetting(t *testing.T) {
	testenv.SetHome(t, t.TempDir())
	writeInventoryConfig(t, true, `{"user_mode":true,"log_path":"/tmp/runtime.jsonl","cli_access":"restricted"}`)
	if cfg := buildConfig(InstallOptions{UserMode: true}); cfg.CLIAccess != endpointconfig.CLIAccessRestricted {
		t.Fatalf("CLIAccess = %q, want the existing setting carried over", cfg.CLIAccess)
	}
	if cfg := buildConfig(InstallOptions{UserMode: true, CLIAccess: "shared"}); cfg.CLIAccess != endpointconfig.CLIAccessShared {
		t.Fatalf("CLIAccess = %q, want the explicit option to win", cfg.CLIAccess)
	}
}

// Repairing a system config that no longer loads must not open a restricted CLI to every account,
// nor take away pinned runtime telemetry: the helper and Beacon's administrator telemetry settings
// are there only while those were chosen, so they record the settings.
func TestBuildConfigKeepsRestrictionsWhenTheSystemConfigDoesNotLoad(t *testing.T) {
	testenv.RequirePOSIXFileModes(t)
	prevMarked, prevRestricted := systemDashboardMarked, logIsRestricted
	t.Cleanup(func() { systemDashboardMarked, logIsRestricted = prevMarked, prevRestricted })
	systemDashboardMarked = func() bool { return false }
	logIsRestricted = func(string) bool { return false }
	if _, err := endpointconfig.Load(false); err == nil {
		t.Skip("this machine has a loadable system config")
	}
	dir := t.TempDir()
	paths := cliaccess.Paths{Program: filepath.Join(dir, "bin", "beacon"), Helper: filepath.Join(dir, "endpoint", "helper", "beacon-user")}
	t.Cleanup(cliaccess.ReplaceDefaultPathsForTests(paths, true))
	telemetry := managedTelemetryTestPaths(t)

	if cfg := buildConfig(InstallOptions{}); cfg.CLIAccess != "" || cfg.RuntimeTelemetry != "" {
		t.Fatalf("without markers: cli_access %q, runtime_telemetry %q; want the defaults", cfg.CLIAccess, cfg.RuntimeTelemetry)
	}
	if err := os.MkdirAll(filepath.Dir(paths.Helper), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.Helper, []byte("beacon"), 0o711); err != nil {
		t.Fatal(err)
	}
	ReconcileManagedTelemetry(endpointconfig.Config{RuntimeTelemetry: endpointconfig.RuntimeTelemetryManaged, Collector: endpointconfig.Collector{GRPCPort: 4317}})
	if _, err := os.Stat(telemetry.ClaudeDropIn()); err != nil {
		t.Fatal(err)
	}
	cfg := buildConfig(InstallOptions{})
	if cfg.CLIAccess != endpointconfig.CLIAccessRestricted || cfg.RuntimeTelemetry != endpointconfig.RuntimeTelemetryManaged {
		t.Fatalf("from the markers: cli_access %q, runtime_telemetry %q; want restricted and managed", cfg.CLIAccess, cfg.RuntimeTelemetry)
	}
	if cfg := buildConfig(InstallOptions{CLIAccess: endpointconfig.CLIAccessShared, RuntimeTelemetry: endpointconfig.RuntimeTelemetryUser}); cfg.CLIAccess != endpointconfig.CLIAccessShared || cfg.RuntimeTelemetry != endpointconfig.RuntimeTelemetryUser {
		t.Fatalf("explicit options: cli_access %q, runtime_telemetry %q; want them to win", cfg.CLIAccess, cfg.RuntimeTelemetry)
	}
	if cfg.RuntimeTelemetryContent != "" {
		t.Fatalf("full-content settings: runtime_telemetry_content %q, want the default", cfg.RuntimeTelemetryContent)
	}
	// Settings that export no prompt text were written for metadata: a config that no longer loads
	// must not turn prompt export back on.
	ReconcileManagedTelemetry(endpointconfig.Config{RuntimeTelemetry: endpointconfig.RuntimeTelemetryManaged, RuntimeTelemetryContent: endpointconfig.RuntimeTelemetryContentMetadata, Collector: endpointconfig.Collector{GRPCPort: 4317}})
	if cfg := buildConfig(InstallOptions{}); !cfg.RuntimeTelemetryOmitsContent() {
		t.Fatalf("from the settings: runtime_telemetry_content %q, want metadata", cfg.RuntimeTelemetryContent)
	}
	if cfg := buildConfig(InstallOptions{RuntimeTelemetryContent: endpointconfig.RuntimeTelemetryContentFull}); cfg.RuntimeTelemetryOmitsContent() {
		t.Fatalf("explicit option: runtime_telemetry_content %q, want full to win", cfg.RuntimeTelemetryContent)
	}
}

// A system install restricts the CLI when asked and reports it, opens it again when the setting goes
// back to shared, reports nothing for the default, and says when something other than Beacon closed
// the CLI, which leaves each person's setup failing. A user-mode install never touches it.
func TestCLIAccessFollowsTheEndpointSetting(t *testing.T) {
	testenv.RequirePOSIXFileModes(t)
	dir := t.TempDir()
	paths := cliaccess.Paths{Program: filepath.Join(dir, "bin", "beacon"), Helper: filepath.Join(dir, "endpoint", "helper", "beacon-user")}
	if err := os.MkdirAll(filepath.Dir(paths.Program), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.Program, []byte("beacon"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cliaccess.ReplaceDefaultPathsForTests(paths, true))
	t.Cleanup(cliaccess.ReplaceRootCheckForTests(func(string) error { return nil }))
	restricted := endpointconfig.Config{CLIAccess: endpointconfig.CLIAccessRestricted}

	if got := reconcileCLIAccess(endpointconfig.Config{UserMode: true, CLIAccess: "restricted"}); got != nil {
		t.Fatalf("user-mode reconcile = %+v, want nothing", got)
	}
	if got := reconcileCLIAccess(endpointconfig.Config{}); got != nil {
		t.Fatalf("default reconcile = %+v, want nothing", got)
	}
	if got := reconcileCLIAccess(restricted); got == nil || !got.Changed || got.Error != "" || got.Helper != paths.Helper {
		t.Fatalf("restricted reconcile = %+v", got)
	}
	if st := cliAccessStatusFor(restricted, true); st.Mode != endpointconfig.CLIAccessRestricted || st.ProgramOpen || !st.HelperPresent || !*st.HelperCurrent {
		t.Fatalf("restricted status = %+v", st)
	}
	if got := reconcileCLIAccess(endpointconfig.Config{}); got == nil || !got.Changed || got.Mode != endpointconfig.CLIAccessShared {
		t.Fatalf("reconcile back to shared = %+v, want the CLI opened again", got)
	}
	if err := os.Chmod(paths.Program, 0o700); err != nil {
		t.Fatal(err)
	}
	if got := reconcileCLIAccess(endpointconfig.Config{}); got == nil || !got.ProgramClosed {
		t.Fatalf("reconcile of a CLI closed by something else = %+v, want it reported", got)
	}

	// Where restriction is not supported the setting is recorded and said to be so.
	t.Cleanup(cliaccess.ReplaceDefaultPathsForTests(cliaccess.Paths{}, false))
	if got := reconcileCLIAccess(restricted); got == nil || !got.Unsupported {
		t.Fatalf("restricted reconcile without support = %+v", got)
	}
}
