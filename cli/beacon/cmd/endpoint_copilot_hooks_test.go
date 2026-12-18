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

func TestSystemInstallCopilotHooksWritesManagedPolicyAndRemovesUserCopies(t *testing.T) {
	dir := t.TempDir()
	managedPath := filepath.Join(dir, "policy.d", "beacon-copilot.json")
	binaryPath := filepath.Join(dir, "system", "hooks", "beacon-hooks")
	t.Cleanup(endpointhooks.ReplaceCopilotManagedForTests(managedPath, binaryPath))

	oldPriv, oldAccounts, oldLookup, oldRepair := codexHooksPrivileged, localAccountNames, lookupConsoleUser, runHookRepairAsUser
	t.Cleanup(func() {
		codexHooksPrivileged, localAccountNames, lookupConsoleUser, runHookRepairAsUser = oldPriv, oldAccounts, oldLookup, oldRepair
	})
	codexHooksPrivileged = func() bool { return true }

	// Seed a local user account that still has a user-level ~/.copilot/hooks/beacon-copilot.json
	// pointing at the same system log.
	aliceHome := filepath.Join(dir, "home", "alice")
	systemLog := filepath.Join(dir, "var", "log", "runtime.jsonl")
	t.Setenv("COPILOT_HOME", filepath.Join(aliceHome, ".copilot"))
	if _, err := endpointhooks.InstallCopilot(endpointhooks.CopilotOptions{
		Level:    endpointhooks.LevelUser,
		LogPath:  systemLog,
		UserMode: true,
	}); err != nil {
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

	var report bytes.Buffer
	cfg := endpointconfig.Config{UserMode: false, LogPath: systemLog}
	managed, err := installCopilotHooksForSystem(&report, cfg)
	if err != nil || !managed {
		t.Fatalf("installCopilotHooksForSystem = (%v, %v), want (true, nil)", managed, err)
	}
	if st := endpointhooks.CopilotManagedHookStatus(); !st.Installed || st.HooksPath != managedPath {
		t.Fatalf("CopilotManagedHookStatus = %+v, want installed at %q", st, managedPath)
	}
	if len(removedFor) != 1 || !strings.Contains(removedFor[0], "--harness copilot") {
		t.Fatalf("removedFor = %v, want uninstall for alice", removedFor)
	}
	if _, err := os.Stat(managedPath); err != nil {
		t.Fatalf("managed policy drop-in missing: %v", err)
	}

	// Uninstall removes the managed policy file cleanly.
	if _, err := endpointhooks.UninstallCopilotManaged(); err != nil {
		t.Fatal(err)
	}
	if st := endpointhooks.CopilotManagedHookStatus(); st.Installed {
		t.Fatalf("managed policy hooks still installed after uninstall: %+v", st)
	}
}
