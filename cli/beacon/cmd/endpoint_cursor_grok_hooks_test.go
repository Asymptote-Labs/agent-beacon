package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	endpointhooks "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/hooks"
)

func TestSystemInstallCursorAndGrokManagedHooksAndCleanupUserCopies(t *testing.T) {
	dir := t.TempDir()
	cursorManaged := filepath.Join(dir, "Cursor", "hooks.json")
	grokManaged := filepath.Join(dir, "grok", "managed_config.toml")
	binaryPath := filepath.Join(dir, "system", "hooks", "beacon-hooks")
	t.Cleanup(endpointhooks.ReplaceCursorManagedForTests(cursorManaged, binaryPath))
	t.Cleanup(endpointhooks.ReplaceGrokManagedForTests(grokManaged, binaryPath))

	oldPriv, oldAccounts, oldLookup, oldRepair := codexHooksPrivileged, localAccountNames, lookupConsoleUser, runHookRepairAsUser
	t.Cleanup(func() {
		codexHooksPrivileged, localAccountNames, lookupConsoleUser, runHookRepairAsUser = oldPriv, oldAccounts, oldLookup, oldRepair
	})
	codexHooksPrivileged = func() bool { return true }

	aliceHome := filepath.Join(dir, "home", "alice")
	systemLog := filepath.Join(dir, "var", "log", "runtime.jsonl")
	t.Setenv("HOME", aliceHome)
	if _, err := endpointhooks.InstallCursor(endpointhooks.CursorOptions{Level: endpointhooks.LevelUser, LogPath: systemLog, UserMode: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := endpointhooks.InstallGrok(endpointhooks.GrokOptions{Level: endpointhooks.LevelUser, LogPath: systemLog, UserMode: true}); err != nil {
		t.Fatal(err)
	}

	localAccountNames = func() ([]string, error) { return []string{"alice"}, nil }
	lookupConsoleUser = func(name string) (consoleUserInfo, bool, error) {
		return consoleUserInfo{Username: name, HomeDir: aliceHome}, true, nil
	}
	var removedFor []string
	runHookRepairAsUser = func(info consoleUserInfo, args ...string) error {
		removedFor = append(removedFor, info.Username+":"+strings.Join(args, " "))
		return nil
	}

	cfg := endpointconfig.Config{UserMode: false, LogPath: systemLog}
	var report bytes.Buffer
	if managed, err := installCursorHooksForSystem(&report, cfg); err != nil || !managed {
		t.Fatalf("installCursorHooksForSystem = (%v, %v)", managed, err)
	}
	if managed, err := installGrokHooksForSystem(&report, cfg); err != nil || !managed {
		t.Fatalf("installGrokHooksForSystem = (%v, %v)", managed, err)
	}
	if _, err := os.Stat(cursorManaged); err != nil {
		t.Fatalf("Cursor managed hooks missing: %v", err)
	}
	if _, err := os.Stat(grokManaged); err != nil {
		t.Fatalf("Grok managed hooks missing: %v", err)
	}
	if len(removedFor) != 2 {
		t.Fatalf("removedFor = %v, want cursor and grok uninstalls for alice", removedFor)
	}
}
