package hooks

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
)

// Claude Code runs a handler defined in more than one settings file once, so the managed hooks
// record nothing twice beside a person's own copy only while every command is byte for byte what a
// system endpoint's per-person install writes into ~/.claude/settings.json.
func TestClaudeManagedHooksAreThePerPersonHooksOfASystemEndpoint(t *testing.T) {
	previous := managedHookBinaryPath
	managedHookBinaryPath = func() (string, error) { return endpointHookBinaryPath(false) }
	t.Cleanup(func() { managedHookBinaryPath = previous })

	logPath := endpointconfig.SystemLogPath()
	managed, err := ClaudeManagedHooks(logPath)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string][]settingsHookGroup
	if err := json.Unmarshal(managed, &got); err != nil {
		t.Fatalf("decode %s: %v", managed, err)
	}

	// What installRuntimeHooks writes for a system endpoint, without writing the system binary.
	binaryPath, _ := endpointHookBinaryPath(false)
	settingsPath := filepath.Join(t.TempDir(), ".claude", "settings.json")
	if err := os.MkdirAll(filepath.Dir(settingsPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := installClaudeSettings(settingsPath, binaryPath, logPath, endpointConfigPathForHook(logPath, false)); err != nil {
		t.Fatal(err)
	}
	settings, err := readSettingsHooks(settingsPath)
	if err != nil {
		t.Fatal(err)
	}

	if len(got) != len(settings.hooks) {
		t.Fatalf("managed events = %d, per-person events = %d", len(got), len(settings.hooks))
	}
	for event, groups := range settings.hooks {
		if !reflect.DeepEqual(hookCommands(got[event]), hookCommands(groups)) {
			t.Errorf("%s: managed %v, per-person %v", event, hookCommands(got[event]), hookCommands(groups))
		}
		if len(got[event]) != len(groups) || got[event][0].Matcher != groups[0].Matcher {
			t.Errorf("%s: managed matcher differs from the per-person one", event)
		}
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
