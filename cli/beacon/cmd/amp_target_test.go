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

// The wiring test: every alias resolves to the amp target, the install switch writes the plugin
// where Amp looks, status sees it, and uninstall removes it.
func TestInstallEndpointHookTargetHandlesAmp(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	t.Setenv("XDG_CONFIG_HOME", "")

	previousLevel := endpointOpts.hookLevel
	endpointOpts.hookLevel = string(endpointhooks.LevelUser)
	t.Cleanup(func() { endpointOpts.hookLevel = previousLevel })

	for _, spelling := range []string{"amp", "ampcode", "amp-code", "amp-cli", "AMP"} {
		targets, err := canonicalHookTargets([]string{spelling})
		if err != nil || len(targets) != 1 || targets[0] != "amp" {
			t.Fatalf("--harness %s resolved to %v, %v; want [amp]", spelling, targets, err)
		}
	}

	cfg := endpointconfig.Config{
		LogPath:  filepath.Join(t.TempDir(), "runtime.jsonl"),
		UserMode: true,
	}
	if err := installEndpointHookTarget("amp", cfg); err != nil {
		t.Fatalf("installEndpointHookTarget(amp) returned error: %v", err)
	}

	path := filepath.Join(home, ".config", "amp", "plugins", "beacon.ts")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("the install wrote no plugin at %s: %v", path, err)
	}
	if !strings.Contains(string(data), endpointhooks.AmpManagedPluginMarker) {
		t.Fatal("the installed plugin carries no Beacon marker")
	}
	if !strings.Contains(string(data), `"amp-event"`) {
		t.Fatalf("the installed plugin does not invoke amp-event:\n%s", data)
	}
	if status := endpointhooks.AmpHookStatus(endpointhooks.AmpOptions{Level: endpointhooks.LevelUser, LogPath: cfg.LogPath, UserMode: true}); !status.Installed {
		t.Fatalf("status after install = %+v, want installed", status)
	}

	if err := uninstallEndpointHookTarget("amp", cfg); err != nil {
		t.Fatalf("uninstallEndpointHookTarget(amp) returned error: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("the plugin survived uninstall: %v", err)
	}
}
