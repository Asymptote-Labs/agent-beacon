package harness

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/hooks"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
)

// With XDG_CONFIG_HOME set, Kilo's config directory is $XDG_CONFIG_HOME/kilo, so that is the
// directory whose presence counts as evidence of the runtime and whose plugin discovery reports.
func TestDiscoverKiloHonorsXDGConfigHome(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	t.Setenv("PATH", t.TempDir())
	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)
	t.Setenv("KILO_CONFIG_DIR", "")
	pluginPath := filepath.Join(xdg, "kilo", "plugin", "beacon.ts")
	if err := os.MkdirAll(filepath.Dir(pluginPath), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pluginPath, []byte("// "+hooks.KiloManagedPluginMarker), 0600); err != nil {
		t.Fatal(err)
	}

	h := DiscoverKilo()
	if !h.Detected || h.ConfigPath != pluginPath || h.TelemetryStatus != TelemetryEnabled {
		t.Fatalf("DiscoverKilo = %#v, want detected, enabled at %q", h, pluginPath)
	}

	// A stale ~/.config/kilo is not evidence once XDG_CONFIG_HOME points elsewhere.
	if err := os.RemoveAll(filepath.Join(xdg, "kilo")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, ".config", "kilo"), 0755); err != nil {
		t.Fatal(err)
	}
	if h := DiscoverKilo(); h.Detected {
		t.Fatalf("DiscoverKilo detected Kilo from ~/.config/kilo with XDG_CONFIG_HOME set elsewhere: %#v", h)
	}
}

// KILO_PURE=1 disables all external plugins, so a managed plugin in place still reports disabled.
func TestDiscoverKiloReportsPureModeAsDisabled(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	t.Setenv("PATH", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("KILO_CONFIG_DIR", "")
	t.Setenv("KILO_PURE", "1")
	pluginPath := filepath.Join(home, ".config", "kilo", "plugin", "beacon.ts")
	if err := os.MkdirAll(filepath.Dir(pluginPath), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pluginPath, []byte("// "+hooks.KiloManagedPluginMarker), 0600); err != nil {
		t.Fatal(err)
	}

	h := DiscoverKilo()
	if !h.Detected || h.TelemetryStatus != TelemetryDisabled {
		t.Fatalf("DiscoverKilo = %#v, want detected, disabled under KILO_PURE=1", h)
	}
}
