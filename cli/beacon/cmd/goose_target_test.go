package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/diagnostics"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/harness"
	endpointhooks "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/hooks"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/lifecycle"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
)

func gooseCLIHome(t *testing.T) (home, work string, cfg endpointconfig.Config) {
	t.Helper()
	home = t.TempDir()
	work = t.TempDir()
	testenv.SetHome(t, home)
	t.Chdir(work)
	t.Setenv("GOOSE_PATH_ROOT", "")

	origLevel := endpointOpts.hookLevel
	t.Cleanup(func() { endpointOpts.hookLevel = origLevel })
	endpointOpts.hookLevel = "user"

	return home, work, endpointconfig.Config{LogPath: filepath.Join(home, "runtime.jsonl"), UserMode: true}
}

func TestEndpointHooksInstallStatusAndUninstallGoose(t *testing.T) {
	home, _, cfg := gooseCLIHome(t)
	hooksPath := filepath.Join(home, ".agents", "plugins", "beacon-endpoint", "hooks", "hooks.json")

	if err := installEndpointHookTarget("goose", cfg); err != nil {
		t.Fatalf("installEndpointHookTarget(goose): %v", err)
	}
	data, err := os.ReadFile(hooksPath)
	if err != nil {
		t.Fatalf("install did not write %s: %v", hooksPath, err)
	}
	if !strings.Contains(string(data), "--platform goose") {
		t.Fatalf("hooks.json does not carry --platform goose:\n%s", data)
	}
	for _, event := range []string{"SessionStart", "UserPromptSubmit", "PreToolUse", "PostToolUse", "PostToolUseFailure", "Stop", "SessionEnd"} {
		if !strings.Contains(string(data), `"`+event+`"`) {
			t.Errorf("hooks.json missing event %q", event)
		}
	}

	statuses := hookStatusesWithConfig([]string{"goose"}, cfg)
	if got := statuses["goose"]; !got.Installed || got.Status != "configured" || got.Path != hooksPath {
		t.Fatalf("hook status after install = %#v, want installed+configured at %s", got, hooksPath)
	}

	// Disabling the plugin in ~/.config/goose/settings.json flips hook status to "disabled".
	settingsPath := filepath.Join(home, ".config", "goose", "settings.json")
	if err := os.MkdirAll(filepath.Dir(settingsPath), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(settingsPath, []byte(`{"disabledPlugins":["beacon-endpoint"]}`), 0644); err != nil {
		t.Fatal(err)
	}
	statuses = hookStatusesWithConfig([]string{"goose"}, cfg)
	if got := statuses["goose"]; !got.Installed || got.Status != "disabled" {
		t.Fatalf("hook status when disabled = %#v, want installed=true status=disabled", got)
	}

	if err := uninstallEndpointHookTarget("goose", cfg); err != nil {
		t.Fatalf("uninstallEndpointHookTarget(goose): %v", err)
	}
	if _, err := os.Stat(filepath.Join(home, ".agents", "plugins", "beacon-endpoint")); !os.IsNotExist(err) {
		t.Fatalf("uninstall left beacon-endpoint directory behind: %v", err)
	}
}

func TestEndpointHooksInstallGooseAtProjectLevel(t *testing.T) {
	home, _, cfg := gooseCLIHome(t)
	endpointOpts.hookLevel = "project"

	if err := installEndpointHookTarget("goose", cfg); err != nil {
		t.Fatalf("installEndpointHookTarget(goose, project): %v", err)
	}
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	projectHooks := filepath.Join(cwd, ".agents", "plugins", "beacon-endpoint", "hooks", "hooks.json")
	if _, err := os.Stat(projectHooks); err != nil {
		t.Fatalf("project install did not write %s: %v", projectHooks, err)
	}
	userHooks := filepath.Join(home, ".agents", "plugins", "beacon-endpoint", "hooks", "hooks.json")
	if _, err := os.Stat(userHooks); !os.IsNotExist(err) {
		t.Fatalf("project install also wrote user-scope file: %v", err)
	}
}

func TestGooseTargetAliasesAndAutoInstall(t *testing.T) {
	for _, alias := range []string{"goose", "goose-cli", "goose_cli"} {
		targets, err := canonicalHookTargets([]string{alias})
		if err != nil || len(targets) != 1 || targets[0] != "goose" {
			t.Errorf("canonicalHookTargets(%q) = (%v, %v), want [goose]", alias, targets, err)
		}
		target, ok := normalizeEndpointTarget(alias)
		if !ok || target.Name != "goose" || target.Kind != endpointTargetHook {
			t.Errorf("normalizeEndpointTarget(%q) = (%+v, %v), want hook target goose", alias, target, ok)
		}
	}

	// GooseAI is a different company's inference service and must never map to goose.
	for _, rejected := range []string{"gooseai", "goose-ai", "goose.ai"} {
		if _, err := canonicalHookTargets([]string{rejected}); err == nil {
			t.Errorf("canonicalHookTargets(%q) unexpectedly succeeded", rejected)
		}
		if _, ok := normalizeEndpointTarget(rejected); ok {
			t.Errorf("normalizeEndpointTarget(%q) unexpectedly succeeded", rejected)
		}
	}

	// Auto-install selects goose when goose is detected.
	selection, err := resolveEndpointTargets("auto", []harness.Harness{
		{Name: "goose", DisplayName: "goose", Detected: true, Capability: "hooks"},
	})
	if err != nil {
		t.Fatalf("resolveEndpointTargets(auto): %v", err)
	}
	if len(selection.Hooks) != 1 || selection.Hooks[0] != "goose" {
		t.Fatalf("auto selection hooks = %v, want [goose]", selection.Hooks)
	}
}

func TestDoctorReportsDisabledAndShadowedGoosePlugin(t *testing.T) {
	home, work, cfg := gooseCLIHome(t)
	if err := installEndpointHookTarget("goose", cfg); err != nil {
		t.Fatal(err)
	}

	// 1. Disabled in disabledPlugins.
	settingsPath := filepath.Join(home, ".config", "goose", "settings.json")
	if err := os.MkdirAll(filepath.Dir(settingsPath), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(settingsPath, []byte(`{"disabledPlugins":["beacon-endpoint"]}`), 0644); err != nil {
		t.Fatal(err)
	}
	disabledHarness := harness.DiscoverGoose()
	doc := buildDoctorResult(lifecycle.Status{
		LogPath:    cfg.LogPath,
		RuntimeLog: lifecycle.RuntimeLogSource{EffectiveUserMode: true},
		Harnesses:  []harness.Harness{disabledHarness},
	}, time.Now())
	foundDisabled := false
	for _, c := range doc.Checks {
		if c.Name == "harness" && c.Target == "goose" {
			foundDisabled = true
			if c.Status != diagnostics.StatusWarn || !strings.Contains(c.Message, "disabled") || !strings.Contains(c.Action, "disabledPlugins") {
				t.Fatalf("disabled goose doctor check = %+v, want warn mentioning disabledPlugins", c)
			}
		}
	}
	if !foundDisabled {
		t.Fatalf("doctor checks missing goose harness check: %+v", doc.Checks)
	}

	// 2. Shadowed by a non-Beacon project-scope beacon-endpoint plugin.
	if err := os.Remove(settingsPath); err != nil {
		t.Fatal(err)
	}
	projectHooks := filepath.Join(work, ".agents", "plugins", "beacon-endpoint", "hooks", "hooks.json")
	if err := os.MkdirAll(filepath.Dir(projectHooks), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(projectHooks, []byte(`{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"echo other"}]}]}}`), 0644); err != nil {
		t.Fatal(err)
	}
	shadowedHarness := harness.DiscoverGoose()
	if !endpointhooks.IsGooseInstalled(endpointhooks.GooseOptions{Level: endpointhooks.LevelUser, UserMode: true}) {
		t.Fatal("expected user goose hooks to remain installed")
	}
	doc = buildDoctorResult(lifecycle.Status{
		LogPath:    cfg.LogPath,
		RuntimeLog: lifecycle.RuntimeLogSource{EffectiveUserMode: true},
		Harnesses:  []harness.Harness{shadowedHarness},
	}, time.Now())
	foundShadow := false
	for _, c := range doc.Checks {
		if c.Name == "harness" && c.Target == "goose" {
			foundShadow = true
			if c.Status != diagnostics.StatusWarn || !strings.Contains(c.Message, "shadowed") {
				t.Fatalf("shadowed goose doctor check = %+v, want warn mentioning shadowed", c)
			}
		}
	}
	if !foundShadow {
		t.Fatalf("doctor checks missing shadowed goose check: %+v", doc.Checks)
	}
}
