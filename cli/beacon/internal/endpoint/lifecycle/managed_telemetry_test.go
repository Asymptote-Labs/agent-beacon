package lifecycle

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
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

// Leaving prompts out of the runtimes' export is an administrator's choice too: an upgrade that
// dropped it would turn prompt export back on.
func TestBuildConfigKeepsTheRuntimeTelemetryContentSetting(t *testing.T) {
	testenv.SetHome(t, t.TempDir())
	writeInventoryConfig(t, true, `{"user_mode":true,"log_path":"/tmp/runtime.jsonl","runtime_telemetry_content":"metadata"}`)
	if cfg := buildConfig(InstallOptions{UserMode: true}); !cfg.RuntimeTelemetryOmitsContent() {
		t.Fatalf("RuntimeTelemetryContent = %q, want the existing setting carried over", cfg.RuntimeTelemetryContent)
	}
	if cfg := buildConfig(InstallOptions{UserMode: true, RuntimeTelemetryContent: "full"}); cfg.RuntimeTelemetryOmitsContent() {
		t.Fatalf("RuntimeTelemetryContent = %q, want the explicit option to win", cfg.RuntimeTelemetryContent)
	}
	writeInventoryConfig(t, true, `{"user_mode":true,"log_path":"/tmp/runtime.jsonl","runtime_telemetry_content":"none"}`)
	if cfg := buildConfig(InstallOptions{UserMode: true}); cfg.RuntimeTelemetryContent != "" {
		t.Fatalf("RuntimeTelemetryContent = %q, want an unrecognized value dropped", cfg.RuntimeTelemetryContent)
	}
}

// The administrator settings follow the content setting.
func TestManagedTelemetrySettingsCarryTheContentSetting(t *testing.T) {
	cfg := endpointconfig.Config{RuntimeTelemetry: endpointconfig.RuntimeTelemetryManaged, RuntimeTelemetryContent: " Metadata "}
	if settings, _ := managedTelemetrySettings(cfg, false); !settings.OmitContent {
		t.Fatalf("settings = %+v, want OmitContent", settings)
	}
	cfg.RuntimeTelemetryContent = ""
	if settings, _ := managedTelemetrySettings(cfg, false); settings.OmitContent {
		t.Fatalf("settings = %+v, want content by default", settings)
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

// A system endpoint that pins Claude Code puts its hooks in the same drop-in, after putting the
// binary they run in place; when that fails the telemetry is still pinned and the result says why
// the hooks are not. Status renders them without writing anything.
func TestManagedTelemetryCarriesClaudeHooks(t *testing.T) {
	paths := managedTelemetryTestPaths(t)
	var installs int
	var fail error
	previous := managedClaudeHooks
	managedClaudeHooks = func(logPath string, install bool) (json.RawMessage, error) {
		if install {
			installs++
			if fail != nil {
				return nil, fail
			}
		}
		return json.RawMessage(`{"SessionStart":[{"hooks":[{"type":"command","command":"beacon-hooks --log ` + logPath + ` session-start"}]}]}`), nil
	}
	t.Cleanup(func() { managedClaudeHooks = previous })

	managed := endpointconfig.Config{RuntimeTelemetry: endpointconfig.RuntimeTelemetryManaged, LogPath: "/var/log/beacon-agent/runtime.jsonl", Collector: endpointconfig.Collector{GRPCPort: 4317}}
	ReconcileManagedTelemetry(managed)
	data, err := os.ReadFile(paths.ClaudeDropIn())
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Env   map[string]string `json:"env"`
		Hooks map[string]any    `json:"hooks"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Hooks["SessionStart"] == nil || doc.Env["OTEL_EXPORTER_OTLP_ENDPOINT"] == "" {
		t.Fatalf("drop-in = %s, want hooks beside the env", data)
	}
	if installs != 1 {
		t.Fatalf("hooks binary installed %d times, want once", installs)
	}
	if st := managedTelemetryStatusFor(managed); installs != 1 || st.Runtimes[0].State != managedtelemetry.StateCurrent {
		t.Fatalf("status = %+v after %d installs, want current without installing", st.Runtimes, installs)
	}

	// Without user_hooks naming Claude Code, neither its telemetry nor its hooks are written.
	codexOnly := managed
	codexOnly.UserHooks = "codex"
	restore := ManagedTelemetryRuntimes
	ManagedTelemetryRuntimes = func(endpointconfig.Config) []string { return []string{managedtelemetry.RuntimeCodex} }
	ReconcileManagedTelemetry(codexOnly)
	ManagedTelemetryRuntimes = restore
	if installs != 1 {
		t.Fatalf("hooks binary installed for an endpoint that does not set up Claude Code")
	}
	if _, err := os.Stat(paths.ClaudeDropIn()); !os.IsNotExist(err) {
		t.Fatalf("drop-in kept for an endpoint that does not set up Claude Code: %v", err)
	}

	fail = errors.New("no hooks binary embedded")
	for _, r := range ReconcileManagedTelemetry(managed) {
		if r.Runtime == managedtelemetry.RuntimeClaude && (r.State != managedtelemetry.StateWritten || !strings.Contains(r.Detail, "hooks not written: no hooks binary embedded")) {
			t.Fatalf("reconcile without a binary = %+v, want telemetry written and the hooks' failure named", r)
		}
	}
}

// The metrics temporality a backend was set up for survives a package upgrade, and an explicit
// option replaces it.
func TestBuildConfigKeepsTheClaudeMetricsTemporality(t *testing.T) {
	testenv.SetHome(t, t.TempDir())
	writeInventoryConfig(t, true, `{"user_mode":true,"log_path":"/tmp/runtime.jsonl","claude_metrics_temporality":"cumulative"}`)
	if cfg := buildConfig(InstallOptions{UserMode: true}); cfg.ClaudeMetricsTemporality != endpointconfig.ClaudeMetricsCumulative {
		t.Fatalf("ClaudeMetricsTemporality = %q, want the existing setting carried over", cfg.ClaudeMetricsTemporality)
	}
	if cfg := buildConfig(InstallOptions{UserMode: true, ClaudeMetricsTemporality: "delta"}); cfg.ClaudeMetricsTemporality != endpointconfig.ClaudeMetricsDelta {
		t.Fatalf("ClaudeMetricsTemporality = %q, want the explicit option to win", cfg.ClaudeMetricsTemporality)
	}
	writeInventoryConfig(t, true, `{"user_mode":true,"log_path":"/tmp/runtime.jsonl","claude_metrics_temporality":"sometimes"}`)
	if cfg := buildConfig(InstallOptions{UserMode: true}); cfg.ClaudeMetricsTemporality != "" {
		t.Fatalf("ClaudeMetricsTemporality = %q, want an unrecognized value dropped", cfg.ClaudeMetricsTemporality)
	}
}
