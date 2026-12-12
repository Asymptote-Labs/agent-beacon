package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	endpointhooks "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/hooks"
)

// The CLI's alias registry and the hooks package's target table must name the same targets.
//
// Install, uninstall, status, doctor, repair and the dashboard all walk endpointhooks.Targets, so
// the remaining way to drift is between it and the alias rows that `--harness` resolves through: an
// alias row with no target tab-completes, documents, and then refuses to install, and a target with
// no alias row can never be asked for by name.
func TestEveryHookTargetIsWired(t *testing.T) {
	aliased := map[string]bool{}
	for _, target := range harnessTargets {
		if target.endpointKind != endpointTargetHook && len(target.hookAliases) == 0 {
			continue
		}
		aliased[target.name] = true
		if _, ok := endpointhooks.LookupTarget(target.name); !ok {
			t.Errorf("%s is a hook target but is not in endpointhooks.Targets", target.name)
		}
	}
	for _, name := range endpointhooks.TargetNames() {
		if !aliased[name] {
			t.Errorf("%s is in endpointhooks.Targets but no --harness spelling resolves to it", name)
		}
	}
}

// The install -> status -> uninstall round trip for Qwen Code, through the CLI entry points rather
// than the package API, so the target row does the thing its name claims.
func TestEndpointHooksInstallAndUninstallQwen(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("QWEN_HOME", "")
	cfg := endpointconfig.Config{LogPath: filepath.Join(home, "runtime.jsonl"), UserMode: true}

	origLevel := endpointOpts.hookLevel
	t.Cleanup(func() { endpointOpts.hookLevel = origLevel })
	endpointOpts.hookLevel = "user"

	settings := filepath.Join(home, ".qwen", "settings.json")
	if err := installEndpointHookTarget("qwen", cfg); err != nil {
		t.Fatalf("installEndpointHookTarget(qwen) returned error: %v", err)
	}
	data, err := os.ReadFile(settings)
	if err != nil {
		t.Fatalf("install did not write %s: %v", settings, err)
	}
	if !strings.Contains(string(data), "--platform qwen") {
		t.Fatalf("settings do not carry the Qwen hook command:\n%s", data)
	}

	if err := uninstallEndpointHookTarget("qwen", cfg); err != nil {
		t.Fatalf("uninstallEndpointHookTarget(qwen) returned error: %v", err)
	}
	data, err = os.ReadFile(settings)
	if err != nil {
		t.Fatalf("uninstall removed the settings file itself: %v", err)
	}
	if strings.Contains(string(data), "--platform qwen") {
		t.Fatalf("uninstall left the Qwen hook behind:\n%s", data)
	}
}
