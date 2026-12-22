package hooks

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/hookcmd"
)

// With managed hooks turned off, as in tests, there is nothing to render or write.
func TestClaudeManagedHooksOffWritesNothing(t *testing.T) {
	if hooks, err := ClaudeManagedHooks(""); err != nil || hooks != nil {
		t.Fatalf("ClaudeManagedHooks = %s, %v; want nothing", hooks, err)
	}
	if err := WriteManagedHookBinary(); err != nil {
		t.Fatal(err)
	}
}

// The managed hooks run the binary WriteManagedHookBinary puts in place.
func TestWriteManagedHookBinaryInstallsWhatTheHooksRun(t *testing.T) {
	_, binaryPath := managedCodexFixture(t)
	if err := WriteManagedHookBinary(); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(binaryPath); err != nil || !info.Mode().IsRegular() {
		t.Fatalf("hooks binary at %s: %v", binaryPath, err)
	}
	managed, err := ClaudeManagedHooks("")
	if err != nil {
		t.Fatal(err)
	}
	var got map[string][]settingsHookGroup
	if err := json.Unmarshal(managed, &got); err != nil {
		t.Fatal(err)
	}
	if want := claudeHookGroups(claudeHookShellFor(binaryPath, endpointconfig.SystemLogPath(), endpointconfig.ConfigPath(false)))["SessionStart"][0].Hooks[0].Command; got["SessionStart"][0].Hooks[0].Command != want {
		t.Fatalf("SessionStart = %q, want %q", got["SessionStart"][0].Hooks[0].Command, want)
	}
}

// When Claude Code's managed drop-in is active for the same log (including a custom --log-path
// outside /var/log), a per-person InstallClaude writes byte-for-byte identical commands (same
// system binary and system config) so Claude Code deduplicates handlers natively.
func TestInstallClaudeAlignsWithActiveManagedDropInIncludingCustomLogPath(t *testing.T) {
	_, binaryPath := managedCodexFixture(t)
	if err := WriteManagedHookBinary(); err != nil {
		t.Fatal(err)
	}
	managedDir := t.TempDir()
	t.Cleanup(ReplaceClaudeManagedForTests(managedDir))

	customLog := filepath.Join(t.TempDir(), "custom-data", "runtime.jsonl")
	managedRaw, err := ClaudeManagedHooks(customLog)
	if err != nil {
		t.Fatal(err)
	}
	dropInPath := filepath.Join(managedDir, "managed-settings.d", hookcmd.ClaudeManagedDropInName)
	if err := os.MkdirAll(filepath.Dir(dropInPath), 0o755); err != nil {
		t.Fatal(err)
	}
	dropInDoc := map[string]json.RawMessage{"hooks": managedRaw}
	dropInBytes, err := json.Marshal(dropInDoc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dropInPath, dropInBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	home := t.TempDir()
	t.Setenv("HOME", home)
	status, err := InstallClaude(ClaudeOptions{Level: LevelUser, LogPath: customLog, UserMode: true})
	if err != nil {
		t.Fatal(err)
	}
	if !sameHookPath(status.BinaryPath, binaryPath) {
		t.Fatalf("InstallClaude BinaryPath = %q, want managed binary %q", status.BinaryPath, binaryPath)
	}

	userSettings, err := readSettingsHooks(status.SettingsPath)
	if err != nil {
		t.Fatal(err)
	}
	var managedGroups map[string][]settingsHookGroup
	if err := json.Unmarshal(managedRaw, &managedGroups); err != nil {
		t.Fatal(err)
	}
	for event, wantGroups := range managedGroups {
		gotGroups := userSettings.hooks[event]
		if len(gotGroups) != len(wantGroups) || len(gotGroups[0].Hooks) == 0 {
			t.Fatalf("event %s: got %d groups, want %d", event, len(gotGroups), len(wantGroups))
		}
		if got, want := gotGroups[0].Hooks[0].Command, wantGroups[0].Hooks[0].Command; got != want {
			t.Fatalf("event %s command:\n got  %q\n want %q", event, got, want)
		}
	}

	// Status should report aligned (not NeedsReinstall).
	if st := ClaudeHookStatus(ClaudeOptions{Level: LevelUser, LogPath: customLog, UserMode: true}); !st.Installed || st.NeedsReinstall {
		t.Fatalf("aligned status = %+v, want Installed=true NeedsReinstall=false", st)
	}
}

// Even without a managed drop-in, endpointConfigPathForHook routes a custom --log-path that
// matches the system endpoint's configured log_path to the system config.
func TestEndpointConfigPathForHookMatchesCustomSystemLogPath(t *testing.T) {
	customLog := filepath.Join(t.TempDir(), "data", "beacon", "runtime.jsonl")
	prevLoad := loadSystemEndpointConfig
	loadSystemEndpointConfig = func() (endpointconfig.Config, error) {
		return endpointconfig.Config{LogPath: customLog}, nil
	}
	t.Cleanup(func() { loadSystemEndpointConfig = prevLoad })

	if got, want := endpointConfigPathForHook(customLog, true), endpointconfig.ConfigPath(false); got != want {
		t.Fatalf("endpointConfigPathForHook(customLog, true) = %q, want system config %q", got, want)
	}
	otherLog := filepath.Join(t.TempDir(), "other", "runtime.jsonl")
	if got, want := endpointConfigPathForHook(otherLog, true), endpointconfig.ConfigPath(true); got != want {
		t.Fatalf("endpointConfigPathForHook(otherLog, true) = %q, want user config %q", got, want)
	}
}
