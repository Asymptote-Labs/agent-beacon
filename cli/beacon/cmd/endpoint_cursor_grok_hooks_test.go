package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	endpointhooks "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/hooks"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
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
	if err := os.MkdirAll(aliceHome, 0o755); err != nil {
		t.Fatal(err)
	}
	systemLog := filepath.Join(dir, "var", "log", "runtime.jsonl")
	testenv.SetHome(t, aliceHome)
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

func TestManagedCursorAndGrokRespectUserHooksList(t *testing.T) {
	dir := t.TempDir()
	cursorManaged := filepath.Join(dir, "Cursor", "hooks.json")
	grokManaged := filepath.Join(dir, "grok", "managed_config.toml")
	binaryPath := filepath.Join(dir, "system", "hooks", "beacon-hooks")
	t.Cleanup(endpointhooks.ReplaceCursorManagedForTests(cursorManaged, binaryPath))
	t.Cleanup(endpointhooks.ReplaceGrokManagedForTests(grokManaged, binaryPath))

	oldPriv, oldCfg, oldUserMode, oldHome := codexHooksPrivileged, installedEndpointConfig, endpointOpts.userMode, privilegedRunInPersonsHome
	t.Cleanup(func() {
		codexHooksPrivileged, installedEndpointConfig, endpointOpts.userMode, privilegedRunInPersonsHome = oldPriv, oldCfg, oldUserMode, oldHome
	})
	codexHooksPrivileged = func() bool { return true }
	endpointOpts.userMode = false
	privilegedRunInPersonsHome = func() bool { return false }

	// Explicit list omitting cursor and grok must NOT include them.
	installedEndpointConfig = func() endpointconfig.Config {
		return endpointconfig.Config{UserMode: false, UserHooks: "claude,codex"}
	}
	targets := endpointInstallHookTargets(endpointTargetSelection{Automatic: true})
	for _, target := range targets {
		if target == "cursor" || target == "grok" {
			t.Fatalf("endpointInstallHookTargets = %v, must not include %q when user_hooks=claude,codex", targets, target)
		}
	}

	// Repair after user_hooks drops cursor and grok removes both managed files.
	logPath := filepath.Join(dir, "runtime.jsonl")
	if _, err := endpointhooks.InstallCursorManaged(logPath); err != nil {
		t.Fatal(err)
	}
	if _, err := endpointhooks.InstallGrokManaged(logPath); err != nil {
		t.Fatal(err)
	}
	var report, out bytes.Buffer
	installEndpointHooks(&report, &out, endpointTargetSelection{Automatic: true})
	if st := endpointhooks.CursorManagedHookStatus(); st.Installed {
		t.Fatalf("managed Cursor hooks stayed installed after user_hooks dropped cursor: %+v", st)
	}
	if st := endpointhooks.GrokManagedHookStatus(); st.Installed {
		t.Fatalf("managed Grok hooks stayed installed after user_hooks dropped grok: %+v", st)
	}
}

func TestConsoleUserHarnessConfiguredRecognizesManagedCursorAndGrokHooks(t *testing.T) {
	dir := t.TempDir()
	cursorManaged := filepath.Join(dir, "Cursor", "hooks.json")
	grokManaged := filepath.Join(dir, "grok", "managed_config.toml")
	binaryPath := filepath.Join(dir, "system", "hooks", "beacon-hooks")
	t.Cleanup(endpointhooks.ReplaceCursorManagedForTests(cursorManaged, binaryPath))
	t.Cleanup(endpointhooks.ReplaceGrokManagedForTests(grokManaged, binaryPath))

	systemLog := filepath.Join(dir, "var", "log", "runtime.jsonl")
	if _, err := endpointhooks.InstallCursorManaged(systemLog); err != nil {
		t.Fatal(err)
	}
	if _, err := endpointhooks.InstallGrokManaged(systemLog); err != nil {
		t.Fatal(err)
	}

	// Cursor-only user whose ~/.cursor/hooks.json was stripped when managed hooks took over.
	cursorOnlyHome := filepath.Join(dir, "home", "cursor-only")
	if err := os.MkdirAll(filepath.Join(cursorOnlyHome, ".cursor"), 0o755); err != nil {
		t.Fatal(err)
	}
	ok, evidence := consoleUserHarnessConfigured(
		consoleUserInfo{Username: "cursor-only", HomeDir: cursorOnlyHome},
		endpointconfig.Config{UserMode: false, LogPath: systemLog},
	)
	if !ok || evidence != cursorManaged {
		t.Fatalf("consoleUserHarnessConfigured(cursor-only) = (%v, %q), want (true, %q)", ok, evidence, cursorManaged)
	}

	// Unconfigured Claude-only user (no ~/.cursor or ~/.grok) must still fail.
	claudeOnlyHome := filepath.Join(dir, "home", "claude-only")
	if err := os.MkdirAll(filepath.Join(claudeOnlyHome, ".claude"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(claudeOnlyHome, ".claude", "settings.json"), []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if ok, evidence := consoleUserHarnessConfigured(
		consoleUserInfo{Username: "claude-only", HomeDir: claudeOnlyHome},
		endpointconfig.Config{UserMode: false, LogPath: systemLog},
	); ok {
		t.Fatalf("consoleUserHarnessConfigured(claude-only) = (true, %q), want false", evidence)
	}
}
