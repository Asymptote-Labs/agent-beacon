package cmd

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/harness"
	endpointhooks "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/hooks"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
)

// The install -> status -> uninstall round trip for Junie CLI through the CLI entry points.
// TestEveryHookTargetIsWired proves each switch has a case; this proves the cases act on Junie's
// own config.json and give the rest of it back unchanged.

func junieCLIHome(t *testing.T) (home, configPath string, cfg endpointconfig.Config) {
	t.Helper()
	home = t.TempDir()
	testenv.SetHome(t, home)
	t.Setenv("JUNIE_HOME", "")

	origLevel := endpointOpts.hookLevel
	t.Cleanup(func() { endpointOpts.hookLevel = origLevel })
	endpointOpts.hookLevel = "user"

	return home,
		filepath.Join(home, ".junie", "config.json"),
		endpointconfig.Config{LogPath: filepath.Join(home, "runtime.jsonl"), UserMode: true}
}

func TestEndpointHooksInstallAndUninstallJunie(t *testing.T) {
	_, configPath, cfg := junieCLIHome(t)
	if err := os.MkdirAll(filepath.Dir(configPath), 0700); err != nil {
		t.Fatal(err)
	}
	original := `{"model":"claude-sonnet","hooks":{"Stop":[{"hooks":[{"type":"command","command":"say done"}]}]}}`
	if err := os.WriteFile(configPath, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}

	if err := installEndpointHookTarget("junie", cfg); err != nil {
		t.Fatalf("installEndpointHookTarget(junie): %v", err)
	}
	written, _ := os.ReadFile(configPath)
	if !strings.Contains(string(written), "--platform junie") {
		t.Fatalf("config does not carry the junie hook command:\n%s", written)
	}
	if strings.Contains(string(written), "PermissionRequest") {
		t.Fatalf("install registered PermissionRequest, which auto-approves on Junie:\n%s", written)
	}
	if !endpointhooks.IsJunieInstalled(endpointhooks.JunieOptions{Level: endpointhooks.LevelUser, LogPath: cfg.LogPath, UserMode: true}) {
		t.Fatal("IsJunieInstalled = false after install")
	}
	statuses := hookStatusesWithConfig([]string{"junie"}, cfg)
	if status, ok := statuses["junie"]; !ok || !status.Installed || status.Path != configPath {
		t.Fatalf("hook status for junie = %#v, want installed at %s", statuses["junie"], configPath)
	}

	if err := uninstallEndpointHookTarget("junie", cfg); err != nil {
		t.Fatalf("uninstallEndpointHookTarget(junie): %v", err)
	}
	after, _ := os.ReadFile(configPath)
	var want, got interface{}
	_ = json.Unmarshal([]byte(original), &want)
	if err := json.Unmarshal(after, &got); err != nil {
		t.Fatalf("config is not JSON after uninstall: %v", err)
	}
	wantJSON, _ := json.Marshal(want)
	gotJSON, _ := json.Marshal(got)
	if string(wantJSON) != string(gotJSON) {
		t.Fatalf("uninstall did not give the config back:\nwant %s\ngot  %s", wantJSON, gotJSON)
	}
}

// Named explicitly, a Junie config Beacon cannot parse is an error; swept up by --all it is
// skipped with a warning, and the targets after it still install and uninstall.
func TestHooksSweepSkipsAnUnparsableJunieConfig(t *testing.T) {
	home, configPath, cfg := junieCLIHome(t)
	t.Setenv("KIRO_HOME", "")
	if err := os.MkdirAll(filepath.Dir(configPath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, []byte(`{"model": `), 0600); err != nil {
		t.Fatal(err)
	}
	kiroHooks := filepath.Join(home, ".kiro", "hooks", "beacon-endpoint.json")

	var warnings bytes.Buffer
	var unreadable *endpointhooks.UnreadableConfigError
	if err := installEndpointHookTargets(&warnings, []string{"junie", "kiro"}, cfg, false); !errors.As(err, &unreadable) {
		t.Fatalf("explicit install err = %v, want UnreadableConfigError", err)
	}
	if err := uninstallEndpointHookTargets(&warnings, []string{"junie"}, cfg, false); !errors.As(err, &unreadable) {
		t.Fatalf("explicit uninstall err = %v, want UnreadableConfigError", err)
	}
	if warnings.Len() != 0 {
		t.Fatalf("explicit targets warned instead of failing: %q", warnings.String())
	}

	if err := installEndpointHookTargets(&warnings, []string{"junie", "kiro"}, cfg, true); err != nil {
		t.Fatalf("install sweep err = %v, want junie skipped", err)
	}
	if _, err := os.Stat(kiroHooks); err != nil {
		t.Fatalf("the target after junie was not installed: %v", err)
	}
	if err := uninstallEndpointHookTargets(&warnings, []string{"junie", "kiro"}, cfg, true); err != nil {
		t.Fatalf("uninstall sweep err = %v, want junie skipped", err)
	}
	if _, err := os.Stat(kiroHooks); !os.IsNotExist(err) {
		t.Fatalf("the target after junie was not uninstalled: %v", err)
	}
	if got := strings.Count(warnings.String(), "Warning: skipped Junie CLI"); got != 2 {
		t.Fatalf("warnings = %q, want one per sweep", warnings.String())
	}
	if data, _ := os.ReadFile(configPath); string(data) != `{"model": ` {
		t.Fatalf("the unparsable config was rewritten: %q", data)
	}
}

func TestEndpointHooksJunieRefusesProjectLevel(t *testing.T) {
	home, _, cfg := junieCLIHome(t)
	endpointOpts.hookLevel = "project"
	err := installEndpointHookTarget("junie", cfg)
	if err == nil || !strings.Contains(err.Error(), "user scope") {
		t.Fatalf("project-level Junie install error = %v, want a refusal naming user scope", err)
	}
	if _, statErr := os.Stat(filepath.Join(home, ".junie")); !os.IsNotExist(statErr) {
		t.Fatal("the refused install wrote into ~/.junie anyway")
	}
}

func TestJunieTargetAliasesResolve(t *testing.T) {
	for _, alias := range []string{"junie", "junie-cli", "junie_cli", "jetbrains-junie"} {
		targets, err := canonicalHookTargets([]string{alias})
		if err != nil || len(targets) != 1 || targets[0] != "junie" {
			t.Errorf("canonicalHookTargets(%q) = %v, %v; want [junie]", alias, targets, err)
		}
	}
	if _, err := canonicalHookTargets([]string{"jetbrains"}); err == nil {
		t.Error("canonicalHookTargets(jetbrains) resolved; the vendor name is not this agent")
	}
	if got := autoEndpointTargets["junie_cli"].Hooks; len(got) != 1 || got[0] != "junie" {
		t.Errorf("autoEndpointTargets[junie_cli].Hooks = %v, want [junie]", got)
	}
}

// Discovery reads the file the installer writes and must agree with it.
func TestJunieDiscoveryTracksTheInstall(t *testing.T) {
	_, configPath, cfg := junieCLIHome(t)
	row := func() harness.Harness {
		for _, h := range harness.DiscoverAll() {
			if h.Name == "junie_cli" {
				return h
			}
		}
		t.Fatal("junie_cli is missing from endpoint discovery")
		return harness.Harness{}
	}
	if got := row().TelemetryStatus; got != harness.TelemetryMissing {
		t.Fatalf("before install: %s, want missing", got)
	}
	if err := os.MkdirAll(filepath.Dir(configPath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, []byte(`{"model": `), 0600); err != nil {
		t.Fatal(err)
	}
	if got := row(); got.TelemetryStatus != harness.TelemetryMisconfigured || !got.Detected {
		t.Fatalf("unparsable config: %s detected=%t, want misconfigured and detected", got.TelemetryStatus, got.Detected)
	}
	if err := os.WriteFile(configPath, []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	if got := row().TelemetryStatus; got != harness.TelemetryDisabled {
		t.Fatalf("config without hooks: %s, want disabled", got)
	}
	if err := installEndpointHookTarget("junie", cfg); err != nil {
		t.Fatal(err)
	}
	if got := row(); got.TelemetryStatus != harness.TelemetryEnabled || got.ConfigPath != configPath {
		t.Fatalf("after install: %s at %s, want enabled at %s", got.TelemetryStatus, got.ConfigPath, configPath)
	}
}
