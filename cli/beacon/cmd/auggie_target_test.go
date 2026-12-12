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

// The install -> status -> uninstall round trip for Auggie CLI through the CLI entry points.
// TestEveryHookTargetIsWired proves each switch has a case; this proves the cases act on Auggie's
// own settings.json and give the rest of it back unchanged.

func auggieCLIHome(t *testing.T) (home, settingsPath string, cfg endpointconfig.Config) {
	t.Helper()
	home = t.TempDir()
	testenv.SetHome(t, home)
	t.Setenv("AUGGIE_CODING_AGENT_DIR", "")
	t.Setenv("AUGMENT_CACHE_DIR", "")

	origLevel := endpointOpts.hookLevel
	t.Cleanup(func() { endpointOpts.hookLevel = origLevel })
	endpointOpts.hookLevel = "user"

	return home,
		filepath.Join(home, ".augment", "settings.json"),
		endpointconfig.Config{LogPath: filepath.Join(home, "runtime.jsonl"), UserMode: true}
}

func sameJSON(t *testing.T, a, b []byte) bool {
	t.Helper()
	var x, y interface{}
	if err := json.Unmarshal(a, &x); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, a)
	}
	if err := json.Unmarshal(b, &y); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, b)
	}
	xs, _ := json.Marshal(x)
	ys, _ := json.Marshal(y)
	return string(xs) == string(ys)
}

func TestEndpointHooksInstallAndUninstallAuggie(t *testing.T) {
	_, settingsPath, cfg := auggieCLIHome(t)
	if err := os.MkdirAll(filepath.Dir(settingsPath), 0700); err != nil {
		t.Fatal(err)
	}
	original := `{"model":"sonnet4.5","hooks":{"Stop":[{"hooks":[{"type":"command","command":"say done","timeout":2000}]}]}}`
	if err := os.WriteFile(settingsPath, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}

	if err := installEndpointHookTarget("auggie", cfg); err != nil {
		t.Fatalf("installEndpointHookTarget(auggie): %v", err)
	}
	written, _ := os.ReadFile(settingsPath)
	if !strings.Contains(string(written), "--platform auggie") || !strings.Contains(string(written), `"PromptSubmit"`) {
		t.Fatalf("settings do not carry the auggie hook commands:\n%s", written)
	}
	if !endpointhooks.IsAuggieInstalled(endpointhooks.AuggieOptions{Level: endpointhooks.LevelUser, LogPath: cfg.LogPath, UserMode: true}) {
		t.Fatal("IsAuggieInstalled = false after install")
	}
	statuses := hookStatusesWithConfig([]string{"auggie"}, cfg)
	if status, ok := statuses["auggie"]; !ok || !status.Installed || status.Path != settingsPath {
		t.Fatalf("hook status for auggie = %#v, want installed at %s", statuses["auggie"], settingsPath)
	}

	if err := uninstallEndpointHookTarget("auggie", cfg); err != nil {
		t.Fatalf("uninstallEndpointHookTarget(auggie): %v", err)
	}
	after, _ := os.ReadFile(settingsPath)
	if !sameJSON(t, []byte(original), after) {
		t.Fatalf("uninstall did not give the settings back:\nwant %s\ngot  %s", original, after)
	}
}

// A workspace's .augment/settings.json is loaded with no trust prompt, so project scope installs
// there and leaves the user settings alone.
// Named explicitly, Auggie settings Beacon cannot parse are an error; swept up by --all they are
// skipped with a warning, and the targets after Auggie still install and uninstall.
func TestHooksSweepSkipsUnparsableAuggieSettings(t *testing.T) {
	home, settingsPath, cfg := auggieCLIHome(t)
	t.Setenv("KIRO_HOME", "")
	if err := os.MkdirAll(filepath.Dir(settingsPath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(settingsPath, []byte(`{"model": `), 0600); err != nil {
		t.Fatal(err)
	}
	kiroHooks := filepath.Join(home, ".kiro", "hooks", "beacon-endpoint.json")

	var warnings bytes.Buffer
	var unreadable *endpointhooks.UnreadableConfigError
	if err := installEndpointHookTargets(&warnings, []string{"auggie", "kiro"}, cfg, false); !errors.As(err, &unreadable) {
		t.Fatalf("explicit install err = %v, want UnreadableConfigError", err)
	}
	if err := uninstallEndpointHookTargets(&warnings, []string{"auggie"}, cfg, false); !errors.As(err, &unreadable) {
		t.Fatalf("explicit uninstall err = %v, want UnreadableConfigError", err)
	}
	if warnings.Len() != 0 {
		t.Fatalf("explicit targets warned instead of failing: %q", warnings.String())
	}

	if err := installEndpointHookTargets(&warnings, []string{"auggie", "kiro"}, cfg, true); err != nil {
		t.Fatalf("install sweep err = %v, want auggie skipped", err)
	}
	if _, err := os.Stat(kiroHooks); err != nil {
		t.Fatalf("the target after auggie was not installed: %v", err)
	}
	if err := uninstallEndpointHookTargets(&warnings, []string{"auggie", "kiro"}, cfg, true); err != nil {
		t.Fatalf("uninstall sweep err = %v, want auggie skipped", err)
	}
	if _, err := os.Stat(kiroHooks); !os.IsNotExist(err) {
		t.Fatalf("the target after auggie was not uninstalled: %v", err)
	}
	if got := strings.Count(warnings.String(), "Warning: skipped Auggie CLI"); got != 2 {
		t.Fatalf("warnings = %q, want one per sweep", warnings.String())
	}
	if data, _ := os.ReadFile(settingsPath); string(data) != `{"model": ` {
		t.Fatalf("the unparsable settings were rewritten: %q", data)
	}
}

func TestEndpointHooksAuggieProjectLevel(t *testing.T) {
	_, userSettings, cfg := auggieCLIHome(t)
	workspace := t.TempDir()
	t.Chdir(workspace)
	endpointOpts.hookLevel = "project"

	if err := installEndpointHookTarget("auggie", cfg); err != nil {
		t.Fatalf("project install: %v", err)
	}
	wd, _ := os.Getwd()
	projectSettings := filepath.Join(wd, ".augment", "settings.json")
	data, err := os.ReadFile(projectSettings)
	if err != nil || !strings.Contains(string(data), "--platform auggie") {
		t.Fatalf("project settings = %q, %v; want Beacon's hooks", data, err)
	}
	if _, err := os.Stat(userSettings); !os.IsNotExist(err) {
		t.Fatalf("a project install wrote the user settings too (%v)", err)
	}
	if err := uninstallEndpointHookTarget("auggie", cfg); err != nil {
		t.Fatal(err)
	}
	if endpointhooks.IsAuggieInstalled(endpointhooks.AuggieOptions{Level: endpointhooks.LevelProject, LogPath: cfg.LogPath, UserMode: true}) {
		t.Fatal("project hooks still installed after uninstall")
	}
}

func TestAuggieTargetAliasesResolve(t *testing.T) {
	for _, alias := range []string{"auggie", "auggie-cli", "auggie_cli"} {
		targets, err := canonicalHookTargets([]string{alias})
		if err != nil || len(targets) != 1 || targets[0] != "auggie" {
			t.Errorf("canonicalHookTargets(%q) = %v, %v; want [auggie]", alias, targets, err)
		}
	}
	if _, err := canonicalHookTargets([]string{"augment"}); err == nil {
		t.Error("canonicalHookTargets(augment) resolved; the company name is not this agent")
	}
	if got := autoEndpointTargets["auggie"].Hooks; len(got) != 1 || got[0] != "auggie" {
		t.Errorf("autoEndpointTargets[auggie].Hooks = %v, want [auggie]", got)
	}
}

// Discovery reads the file the installer writes and must agree with it.
func TestAuggieDiscoveryTracksTheInstall(t *testing.T) {
	home, settingsPath, cfg := auggieCLIHome(t)
	t.Setenv("PATH", t.TempDir())
	row := func() harness.Harness {
		for _, h := range harness.DiscoverAll() {
			if h.Name == "auggie" {
				return h
			}
		}
		t.Fatal("auggie is missing from endpoint discovery")
		return harness.Harness{}
	}
	// ~/.augment alone is written by Augment's IDE extensions too, and is not evidence of Auggie.
	if err := os.MkdirAll(filepath.Join(home, ".augment"), 0700); err != nil {
		t.Fatal(err)
	}
	if got := row(); got.TelemetryStatus != harness.TelemetryMissing || got.Detected {
		t.Fatalf("before install: %s detected=%t, want missing and not detected", got.TelemetryStatus, got.Detected)
	}
	if err := os.WriteFile(settingsPath, []byte(`{"model": `), 0600); err != nil {
		t.Fatal(err)
	}
	if got := row(); got.TelemetryStatus != harness.TelemetryMisconfigured || !got.Detected {
		t.Fatalf("unparsable settings: %s detected=%t, want misconfigured and detected", got.TelemetryStatus, got.Detected)
	}
	if err := os.WriteFile(settingsPath, []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	if got := row().TelemetryStatus; got != harness.TelemetryDisabled {
		t.Fatalf("settings without hooks: %s, want disabled", got)
	}
	if err := installEndpointHookTarget("auggie", cfg); err != nil {
		t.Fatal(err)
	}
	if got := row(); got.TelemetryStatus != harness.TelemetryEnabled || got.ConfigPath != settingsPath {
		t.Fatalf("after install: %s at %s, want enabled at %s", got.TelemetryStatus, got.ConfigPath, settingsPath)
	}
}
