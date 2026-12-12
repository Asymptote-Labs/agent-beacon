package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	endpointhooks "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/hooks"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
)

// The install -> status -> uninstall round trip for Mistral Vibe through the CLI entry points, plus
// the diagnostics wiring that repair, `--all` and the dashboard all read through. Vibe was listed in
// repairTargetOrder but had no case in hookStatusesWithConfig, so repair never saw it as installed
// (and so never rewrote a stale hook after the hooks binary moved), and --all status, the inventory
// hook sweep and the dashboard likewise skipped it.

func vibeCLIHome(t *testing.T) (configPath string, cfg endpointconfig.Config) {
	t.Helper()
	home := t.TempDir()
	testenv.SetHome(t, home)
	t.Setenv("VIBE_HOME", filepath.Join(home, ".vibe"))

	origLevel := endpointOpts.hookLevel
	t.Cleanup(func() { endpointOpts.hookLevel = origLevel })
	endpointOpts.hookLevel = "user"

	configPath = filepath.Join(home, ".vibe", "hooks.toml")
	if err := os.MkdirAll(filepath.Dir(configPath), 0700); err != nil {
		t.Fatal(err)
	}
	return configPath, endpointconfig.Config{LogPath: filepath.Join(home, "runtime.jsonl"), UserMode: true}
}

func TestEndpointHooksInstallStatusAndUninstallVibe(t *testing.T) {
	configPath, cfg := vibeCLIHome(t)

	if err := installEndpointHookTarget("vibe", cfg); err != nil {
		t.Fatalf("installEndpointHookTarget(vibe): %v", err)
	}
	written, _ := os.ReadFile(configPath)
	if !strings.Contains(string(written), "--platform mistral_vibe") {
		t.Fatalf("config does not carry the vibe hook command:\n%s", written)
	}
	if strings.Contains(string(written), "strict") {
		t.Fatalf("install wrote a strict hook, which could deny a call or end a Vibe turn:\n%s", written)
	}

	// The diagnostics status path -- shared by `beacon endpoint repair`, `--all` status, the
	// inventory sweep and the dashboard -- must report Vibe as installed. Before this it had no
	// case in hookStatusesWithConfig and returned nothing for "vibe".
	statuses := hookStatusesWithConfig([]string{"vibe"}, cfg)
	if status, ok := statuses["vibe"]; !ok || !status.Installed || status.Path != configPath {
		t.Fatalf("hook status for vibe = %#v, want installed at %s", statuses["vibe"], configPath)
	}
	// Repair enumerates the targets table through that same status path, so Vibe is reachable.
	if !containsTarget(endpointhooks.TargetNames(), "vibe") {
		t.Fatal("the hook targets table dropped vibe")
	}

	if err := uninstallEndpointHookTarget("vibe", cfg); err != nil {
		t.Fatalf("uninstallEndpointHookTarget(vibe): %v", err)
	}
	if endpointhooks.IsVibeInstalled(endpointhooks.VibeOptions{Level: endpointhooks.LevelUser, LogPath: cfg.LogPath, UserMode: true}) {
		t.Fatal("IsVibeInstalled = true after uninstall")
	}
	if status, ok := hookStatusesWithConfig([]string{"vibe"}, cfg)["vibe"]; !ok || status.Installed {
		t.Fatalf("hook status for vibe after uninstall = %#v, want not installed", status)
	}
}

// Vibe is user scope only (its installer refuses --level project), so user-level `--all` must carry
// it while project-level `--all` must drop it -- otherwise the whole project sweep aborts on Vibe's
// LevelProject error and silently skips every target after it.
func TestAllHookTargetsCoversVibeAtUserScopeOnly(t *testing.T) {
	origLevel := endpointOpts.hookLevel
	t.Cleanup(func() { endpointOpts.hookLevel = origLevel })

	endpointOpts.hookLevel = "user"
	if !containsTarget(allHookTargetsForLevel(), "vibe") {
		t.Fatalf("user-level --all dropped vibe:\n%v", allHookTargetsForLevel())
	}
	endpointOpts.hookLevel = "project"
	if containsTarget(allHookTargetsForLevel(), "vibe") {
		t.Fatalf("project-level --all still carries vibe, whose installer refuses project scope:\n%v", allHookTargetsForLevel())
	}
}
