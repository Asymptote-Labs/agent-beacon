package hooks

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
)

// A system endpoint's per-person hooks run the hooks binary in the person's home, the managed ones
// the system's, so Claude Code would run both. While the managed hooks are active and write to the
// same log, the per-person install takes Beacon's entries out instead of writing them, and reports
// the managed copy; a user-mode endpoint writing its own log keeps its hooks.
func TestManagedClaudeHooksReplaceThePerPersonCopy(t *testing.T) {
	_, _ = managedCodexFixture(t)
	home := t.TempDir()
	testenv.SetHome(t, home)
	logPath := endpointconfig.SystemLogPath()
	perPerson := ClaudeOptions{Level: LevelUser, LogPath: logPath, UserMode: true}
	settingsPath := filepath.Join(home, ".claude", "settings.json")

	if _, err := InstallClaude(perPerson); err != nil {
		t.Fatal(err)
	}
	if !ClaudeUserHooksWriteTo(settingsPath, logPath) {
		t.Fatal("per-person install wrote no hooks for the system log")
	}

	if err := WriteManagedHookBinary(); err != nil {
		t.Fatal(err)
	}
	managed, err := ClaudeManagedHooks(logPath)
	if err != nil {
		t.Fatal(err)
	}
	dropIn := filepath.Join(t.TempDir(), "managed-settings.d", "beacon-telemetry.json")
	if err := os.MkdirAll(filepath.Dir(dropIn), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dropIn, []byte(`{"hooks":`+string(managed)+`}`), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ReplaceClaudeManagedForTests(dropIn))

	// The per-person copy names a different binary: Claude Code counts it as another handler.
	if !ClaudeManagedHooksCover(logPath) {
		t.Fatal("managed hooks not active")
	}
	status, err := InstallClaude(perPerson)
	if err != nil {
		t.Fatal(err)
	}
	if !status.Managed || !status.Installed || status.SettingsPath != dropIn {
		t.Fatalf("install under managed hooks = %+v, want the managed copy reported", status)
	}
	if ClaudeUserHooksWriteTo(settingsPath, logPath) {
		t.Fatal("per-person copy kept beside the managed hooks: every event would be recorded twice")
	}
	if st := ClaudeHookStatus(perPerson); !st.Managed || !st.Installed {
		t.Fatalf("status = %+v, want the managed copy, so a refresh does not write the person's copy again", st)
	}
	if !IsClaudeInstalled(perPerson) {
		t.Fatal("IsClaudeInstalled = false under managed hooks")
	}

	// A user-mode endpoint writes its own log, which the managed hooks do not cover.
	own := ClaudeOptions{Level: LevelUser, UserMode: true}
	if _, ok := managedClaudeHooksCover(own); ok {
		t.Fatal("managed hooks cover a user-mode endpoint's own log")
	}
	if status, err := InstallClaude(own); err != nil || status.Managed {
		t.Fatalf("user-mode install = %+v, %v; want its own hooks", status, err)
	}
	if !ClaudeUserHooksWriteTo(settingsPath, defaultLogPath(true)) {
		t.Fatal("user-mode endpoint's own hooks not written")
	}
}

// Entries whose hooks binary is gone do not stand in for a person's own copy.
func TestManagedClaudeHooksWithoutTheirBinaryCoverNothing(t *testing.T) {
	_, binaryPath := managedCodexFixture(t)
	managed, err := ClaudeManagedHooks("")
	if err != nil {
		t.Fatal(err)
	}
	dropIn := filepath.Join(t.TempDir(), "beacon-telemetry.json")
	if err := os.WriteFile(dropIn, []byte(`{"hooks":`+string(managed)+`}`), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ReplaceClaudeManagedForTests(dropIn))
	if _, err := os.Stat(binaryPath); !os.IsNotExist(err) {
		t.Fatalf("binary unexpectedly present: %v", err)
	}
	if ClaudeManagedHooksCover(endpointconfig.SystemLogPath()) {
		t.Fatal("managed hooks with no binary cover the per-person copy")
	}
}

func hookCommands(groups []settingsHookGroup) []string {
	var commands []string
	for _, group := range groups {
		for _, hook := range group.Hooks {
			commands = append(commands, hook.Command)
		}
	}
	return commands
}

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
	if want := endpointCommandPrefix("claude", binaryPath, endpointconfig.SystemLogPath(), endpointconfig.ConfigPath(false)) + " session-start"; got["SessionStart"][0].Hooks[0].Command != want {
		t.Fatalf("SessionStart = %q, want %q", got["SessionStart"][0].Hooks[0].Command, want)
	}
}
