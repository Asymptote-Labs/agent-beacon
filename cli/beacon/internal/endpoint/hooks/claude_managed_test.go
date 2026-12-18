package hooks

import (
	"encoding/json"
	"os"
	"testing"

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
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
	if want := endpointCommandPrefix("claude", binaryPath, endpointconfig.SystemLogPath(), endpointconfig.ConfigPath(false)) + " session-start"; got["SessionStart"][0].Hooks[0].Command != want {
		t.Fatalf("SessionStart = %q, want %q", got["SessionStart"][0].Hooks[0].Command, want)
	}
}
