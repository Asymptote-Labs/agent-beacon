package cmd

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	endpointhooks "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/hooks"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
)

func crushCLIHome(t *testing.T) (configPath string, cfg endpointconfig.Config) {
	t.Helper()
	home := t.TempDir()
	testenv.SetHome(t, home)
	t.Setenv("CRUSH_GLOBAL_CONFIG", "")
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "xdg"))

	origLevel := endpointOpts.hookLevel
	t.Cleanup(func() { endpointOpts.hookLevel = origLevel })
	endpointOpts.hookLevel = "user"

	return filepath.Join(home, "xdg", "crush", "crush.json"),
		endpointconfig.Config{LogPath: filepath.Join(home, "runtime.jsonl"), UserMode: true}
}

func TestEndpointHooksInstallAndUninstallCrush(t *testing.T) {
	configPath, cfg := crushCLIHome(t)
	if err := os.MkdirAll(filepath.Dir(configPath), 0o700); err != nil {
		t.Fatal(err)
	}
	original := "{\n  \"providers\": {\"openai\": {\"api_key\": \"sk-secret\"}}\n}\n"
	if err := os.WriteFile(configPath, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := installEndpointHookTarget("crush", cfg); err != nil {
		t.Fatalf("install: %v", err)
	}
	written, _ := os.ReadFile(configPath)
	if !strings.Contains(string(written), "--platform crush") || !strings.Contains(string(written), "crush-event") {
		t.Fatalf("config does not carry the crush hook command:\n%s", written)
	}
	statuses := hookStatusesWithConfig([]string{"crush"}, cfg)
	if status := statuses["crush"]; !status.Installed || status.Path != configPath {
		t.Fatalf("hook status = %#v, want installed at %s", status, configPath)
	}
	if got := endpointhooks.CrushHookStatus(endpointhooks.CrushOptions{Level: endpointhooks.LevelUser, LogPath: cfg.LogPath, UserMode: true}).State; got != "installed" {
		t.Fatalf("state = %s, want installed", got)
	}
	if err := uninstallEndpointHookTarget("crush", cfg); err != nil {
		t.Fatalf("uninstall: %v", err)
	}
	if after, _ := os.ReadFile(configPath); string(after) != original {
		t.Fatalf("uninstall did not give the file back:\n%s", after)
	}
}

func TestEndpointHooksCrushRefusesProjectLevelAndJSONC(t *testing.T) {
	configPath, cfg := crushCLIHome(t)
	endpointOpts.hookLevel = "project"
	if err := installEndpointHookTarget("crush", cfg); err == nil || !strings.Contains(err.Error(), "user scope") {
		t.Fatalf("project-level install err = %v, want a refusal naming user scope", err)
	}
	endpointOpts.hookLevel = "user"
	if err := os.MkdirAll(filepath.Dir(configPath), 0o700); err != nil {
		t.Fatal(err)
	}
	jsonc := "{\n  // comment\n}\n"
	if err := os.WriteFile(configPath, []byte(jsonc), 0o600); err != nil {
		t.Fatal(err)
	}
	var unreadable *endpointhooks.UnreadableConfigError
	if err := installEndpointHookTarget("crush", cfg); !errors.As(err, &unreadable) {
		t.Fatalf("JSONC install err = %v, want UnreadableConfigError", err)
	}
	if got, _ := os.ReadFile(configPath); string(got) != jsonc {
		t.Fatal("refused install changed the file")
	}
}

func TestCrushTargetAliasesResolve(t *testing.T) {
	for _, alias := range []string{"crush", "charm-crush"} {
		targets, err := canonicalHookTargets([]string{alias})
		if err != nil || len(targets) != 1 || targets[0] != "crush" {
			t.Errorf("canonicalHookTargets(%q) = %v, %v; want [crush]", alias, targets, err)
		}
	}
	if _, err := canonicalHookTargets([]string{"charm"}); err == nil {
		t.Error("canonicalHookTargets(charm) resolved; the vendor name is not this agent")
	}
	if got := autoEndpointTargets["crush"].Hooks; len(got) != 1 || got[0] != "crush" {
		t.Errorf("autoEndpointTargets[crush].Hooks = %v, want [crush]", got)
	}
}
