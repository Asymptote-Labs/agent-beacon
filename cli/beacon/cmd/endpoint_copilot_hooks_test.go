package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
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

	// Seed two local accounts with user-level ~/.copilot/hooks/beacon-copilot.json pointing at the
	// same system log: alice ALSO has ~/.copilot/hooks/beacon.json (VS Code target), bob does not.
	// Only alice's redundant beacon-copilot.json should be removed; bob's is kept for VS Code Chat.
	aliceHome := filepath.Join(dir, "home", "alice")
	bobHome := filepath.Join(dir, "home", "bob")
	if err := os.MkdirAll(aliceHome, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(bobHome, 0o755); err != nil {
		t.Fatal(err)
	}
	systemLog := filepath.Join(dir, "var", "log", "runtime.jsonl")

	t.Setenv("HOME", aliceHome)
	t.Setenv("USERPROFILE", aliceHome)
	t.Setenv("COPILOT_HOME", filepath.Join(aliceHome, ".copilot"))
	if _, err := endpointhooks.InstallCopilot(endpointhooks.CopilotOptions{
		Level:    endpointhooks.LevelUser,
		LogPath:  systemLog,
		UserMode: true,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := endpointhooks.InstallVSCode(endpointhooks.VSCodeOptions{
		Level:    endpointhooks.LevelUser,
		LogPath:  systemLog,
		UserMode: true,
	}); err != nil {
		t.Fatal(err)
	}

	t.Setenv("HOME", bobHome)
	t.Setenv("USERPROFILE", bobHome)
	t.Setenv("COPILOT_HOME", filepath.Join(bobHome, ".copilot"))
	if _, err := endpointhooks.InstallCopilot(endpointhooks.CopilotOptions{
		Level:    endpointhooks.LevelUser,
		LogPath:  systemLog,
		UserMode: true,
	}); err != nil {
		t.Fatal(err)
	}

	localAccountNames = func() ([]string, error) { return []string{"alice", "bob"}, nil }
	lookupConsoleUser = func(name string) (consoleUserInfo, bool, error) {
		if name == "bob" {
			return consoleUserInfo{Username: name, HomeDir: bobHome}, true, nil
		}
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
	if len(removedFor) != 2 {
		t.Fatalf("removedFor = %v, want uninstall for alice and refresh-install for bob", removedFor)
	}
	if !strings.HasPrefix(removedFor[0], "alice:") || !strings.Contains(removedFor[0], "uninstall --harness copilot") {
		t.Fatalf("removedFor[0] = %q, want copilot uninstall for alice (covered by beacon.json)", removedFor[0])
	}
	if !strings.HasPrefix(removedFor[1], "bob:") || !strings.Contains(removedFor[1], "install --harness copilot") {
		t.Fatalf("removedFor[1] = %q, want copilot install refresh for bob (kept for VS Code Chat)", removedFor[1])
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

func TestManagedCopilotRespectsUserHooksList(t *testing.T) {
	dir := t.TempDir()
	managedPath := filepath.Join(dir, "policy.d", "beacon-copilot.json")
	binaryPath := filepath.Join(dir, "system", "hooks", "beacon-hooks")
	t.Cleanup(endpointhooks.ReplaceCopilotManagedForTests(managedPath, binaryPath))

	oldPriv, oldCfg, oldUserMode, oldHome := codexHooksPrivileged, installedEndpointConfig, endpointOpts.userMode, privilegedRunInPersonsHome
	t.Cleanup(func() {
		codexHooksPrivileged, installedEndpointConfig, endpointOpts.userMode, privilegedRunInPersonsHome = oldPriv, oldCfg, oldUserMode, oldHome
	})
	codexHooksPrivileged = func() bool { return true }
	endpointOpts.userMode = false
	privilegedRunInPersonsHome = func() bool { return false }

	// Explicit user_hooks list omitting copilot must NOT include copilot in automatic targets.
	installedEndpointConfig = func() endpointconfig.Config {
		return endpointconfig.Config{UserMode: false, UserHooks: "claude,codex"}
	}
	targets := endpointInstallHookTargets(endpointTargetSelection{Automatic: true})
	for _, target := range targets {
		if target == "copilot" {
			t.Fatalf("endpointInstallHookTargets = %v, must not include copilot when user_hooks=claude,codex", targets)
		}
	}

	// An existing managed drop-in is removed on repair when user_hooks no longer includes copilot.
	if _, err := endpointhooks.InstallCopilotManaged(filepath.Join(dir, "runtime.jsonl")); err != nil {
		t.Fatal(err)
	}
	var report, out bytes.Buffer
	installEndpointHooks(&report, &out, endpointTargetSelection{Automatic: true})
	if st := endpointhooks.CopilotManagedHookStatus(); st.Installed {
		t.Fatalf("managed Copilot hooks stayed installed after user_hooks dropped copilot: %+v", st)
	}

	// Listing copilot explicitly (or auto/all) includes copilot.
	for _, sel := range []string{"auto", "all", "claude,copilot"} {
		installedEndpointConfig = func() endpointconfig.Config {
			return endpointconfig.Config{UserMode: false, UserHooks: sel}
		}
		got := endpointInstallHookTargets(endpointTargetSelection{Automatic: true})
		found := false
		for _, target := range got {
			if target == "copilot" {
				found = true
			}
		}
		if !found {
			t.Fatalf("user_hooks=%q: targets = %v, want copilot included", sel, got)
		}
	}
}

func TestManagedCopilotDoesNotTriggerUserRepairSweepForNonCopilotAccount(t *testing.T) {
	dir := t.TempDir()
	managedPath := filepath.Join(dir, "policy.d", "beacon-copilot.json")
	binaryPath := filepath.Join(dir, "system", "hooks", "beacon-hooks")
	t.Cleanup(endpointhooks.ReplaceCopilotManagedForTests(managedPath, binaryPath))

	systemLog := filepath.Join(dir, "var", "log", "runtime.jsonl")
	if _, err := endpointhooks.InstallCopilotManaged(systemLog); err != nil {
		t.Fatal(err)
	}

	// Account that never used Copilot (no ~/.copilot/hooks/beacon-copilot.json) must NOT be picked
	// up by installedHookTargetsForUser just because managed policy.d hooks exist.
	cleanHome := filepath.Join(dir, "home", "clean")
	if err := os.MkdirAll(cleanHome, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("COPILOT_HOME", filepath.Join(cleanHome, ".copilot"))
	targets, err := installedHookTargetsForUser(cleanHome, systemLog)
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range targets {
		if target == "copilot" {
			t.Fatalf("installedHookTargetsForUser(cleanHome) = %v, must not include copilot from managed policy alone", targets)
		}
	}

	// Account that actually has its own ~/.copilot/hooks/beacon-copilot.json IS picked up.
	userHome := filepath.Join(dir, "home", "user")
	if err := os.MkdirAll(userHome, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", userHome)
	t.Setenv("USERPROFILE", userHome)
	t.Setenv("COPILOT_HOME", filepath.Join(userHome, ".copilot"))
	if _, err := endpointhooks.InstallCopilot(endpointhooks.CopilotOptions{
		Level:    endpointhooks.LevelUser,
		LogPath:  systemLog,
		UserMode: true,
	}); err != nil {
		t.Fatal(err)
	}
	targets, err = installedHookTargetsForUser(userHome, systemLog)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, target := range targets {
		if target == "copilot" {
			found = true
		}
	}
	if !found {
		t.Fatalf("installedHookTargetsForUser(userHome) = %v, want copilot included when user file exists", targets)
	}

	// For a real Copilot user (in targets) whose OnlyMissing periodic refresh sees a managed-only
	// status, hookTargetNeedsWrite is true when ~/.copilot/hooks/beacon.json is absent (so
	// beacon-copilot.json gets created for VS Code Chat) and false once beacon.json covers the log.
	t.Setenv("HOME", cleanHome)
	t.Setenv("USERPROFILE", cleanHome)
	t.Setenv("COPILOT_HOME", filepath.Join(cleanHome, ".copilot"))
	managedOnly := hookStatusesWithConfig([]string{"copilot"}, endpointconfig.Config{UserMode: false, LogPath: systemLog})["copilot"]
	if !hookTargetNeedsWrite(managedOnly) {
		t.Fatalf("hookTargetNeedsWrite(managedOnly without beacon.json) = false, want true")
	}
	if _, err := endpointhooks.InstallVSCode(endpointhooks.VSCodeOptions{
		Level:    endpointhooks.LevelUser,
		LogPath:  systemLog,
		UserMode: true,
	}); err != nil {
		t.Fatal(err)
	}
	if hookTargetNeedsWrite(managedOnly) {
		t.Fatalf("hookTargetNeedsWrite(managedOnly with beacon.json) = true, want false")
	}

	// For a Windows per-profile repair child (BEACON_INTERNAL_PROFILE_REPAIR=1 running elevated),
	// writesManagedCopilotHooks must be false so installEndpointHookTargetTo reaches InstallCopilot
	// instead of returning early after writing policy.d.
	oldPriv := codexHooksPrivileged
	codexHooksPrivileged = func() bool { return true }
	t.Cleanup(func() { codexHooksPrivileged = oldPriv })
	if !writesManagedCopilotHooks(endpointconfig.Config{UserMode: false, LogPath: systemLog}) {
		t.Fatal("writesManagedCopilotHooks = false for top-level privileged system install")
	}
	t.Setenv("BEACON_INTERNAL_PROFILE_REPAIR", "1")
	if writesManagedCopilotHooks(endpointconfig.Config{UserMode: false, LogPath: systemLog}) {
		t.Fatal("writesManagedCopilotHooks = true inside per-profile repair child (BEACON_INTERNAL_PROFILE_REPAIR=1)")
	}

	// If a kept per-user beacon-copilot.json points at a stale pre-upgrade hooks binary,
	// hookTargetNeedsWrite must return true so OnlyMissing refreshes it.
	profileHome := filepath.Join(dir, "home", "winuser")
	if err := os.MkdirAll(profileHome, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", profileHome)
	t.Setenv("USERPROFILE", profileHome)
	t.Setenv("COPILOT_HOME", filepath.Join(profileHome, ".copilot"))
	if _, err := endpointhooks.InstallCopilot(endpointhooks.CopilotOptions{
		Level:    endpointhooks.LevelUser,
		LogPath:  systemLog,
		UserMode: true,
	}); err != nil {
		t.Fatal(err)
	}
	keptStatus := hookStatusesWithConfig([]string{"copilot"}, endpointconfig.Config{UserMode: false, LogPath: systemLog})["copilot"]
	if hookTargetNeedsWrite(keptStatus) {
		t.Fatalf("hookTargetNeedsWrite(fresh kept copy) = true, want false")
	}
	userBinPath := filepath.Join(profileHome, ".beacon", "endpoint", "hooks", "beacon-hooks")
	if runtime.GOOS == "windows" {
		userBinPath += ".exe"
	}
	if err := os.WriteFile(userBinPath, []byte("old-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	if !hookTargetNeedsWrite(keptStatus) {
		t.Fatalf("hookTargetNeedsWrite(stale pre-upgrade binary) = false, want true")
	}
}
