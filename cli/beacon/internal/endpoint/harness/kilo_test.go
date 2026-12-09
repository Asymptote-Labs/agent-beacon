package harness

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/hooks"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
)

// setupKiloDiscovery isolates discovery from the machine: an empty PATH, and XDG config and data
// homes under home.
func setupKiloDiscovery(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	testenv.SetHome(t, home)
	t.Setenv("PATH", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("XDG_DATA_HOME", "")
	t.Setenv("KILO_CONFIG_DIR", "")
	t.Setenv("KILO_PURE", "")
	return home
}

// With XDG_CONFIG_HOME set, Kilo's config directory is $XDG_CONFIG_HOME/kilo, so that is the
// directory whose contents count as evidence of the runtime and whose plugin discovery reports.
func TestDiscoverKiloHonorsXDGConfigHome(t *testing.T) {
	home := setupKiloDiscovery(t)
	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)
	pluginPath := filepath.Join(xdg, "kilo", "plugin", "beacon.ts")
	writeFile(t, pluginPath, "// "+hooks.KiloManagedPluginMarker, 0o600)
	writeFile(t, filepath.Join(xdg, "kilo", "kilo.json"), "{}", 0o600)

	h := DiscoverKilo()
	if !h.Detected || h.ConfigPath != pluginPath || h.TelemetryStatus != TelemetryEnabled {
		t.Fatalf("DiscoverKilo = %#v, want detected, enabled at %q", h, pluginPath)
	}

	// A stale ~/.config/kilo is not evidence once XDG_CONFIG_HOME points elsewhere.
	if err := os.RemoveAll(filepath.Join(xdg, "kilo")); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(home, ".config", "kilo", "kilo.json"), "{}", 0o600)
	if h := DiscoverKilo(); h.Detected {
		t.Fatalf("DiscoverKilo detected Kilo from ~/.config/kilo with XDG_CONFIG_HOME set elsewhere: %#v", h)
	}
}

// KILO_PURE=1 disables all external plugins, so a managed plugin in place still reports disabled.
func TestDiscoverKiloReportsPureModeAsDisabled(t *testing.T) {
	home := setupKiloDiscovery(t)
	t.Setenv("KILO_PURE", "1")
	pluginPath := filepath.Join(home, ".config", "kilo", "plugin", "beacon.ts")
	writeFile(t, pluginPath, "// "+hooks.KiloManagedPluginMarker, 0o600)
	if err := os.MkdirAll(filepath.Join(home, ".local", "share", "kilo"), 0o755); err != nil {
		t.Fatal(err)
	}

	h := DiscoverKilo()
	if !h.Detected || h.TelemetryStatus != TelemetryDisabled {
		t.Fatalf("DiscoverKilo = %#v, want detected, disabled under KILO_PURE=1", h)
	}
}

// "kilo" is also an unrelated terminal text editor. An editor named kilo on PATH, or the plugin
// directory Beacon itself wrote, must not read as Kilo Code, or auto install would write a plugin
// for the editor and the plugin's directory would keep the false detection alive.
func TestDiscoverKiloIgnoresTheKiloTextEditor(t *testing.T) {
	testenv.RequirePOSIXExecutableFixtures(t)
	home := setupKiloDiscovery(t)
	bin := filepath.Join(t.TempDir(), "bin")
	writeFile(t, filepath.Join(bin, "kilo"), "#!/bin/sh\necho kilo 0.0.1\n", 0o755)
	t.Setenv("PATH", bin)
	h := DiscoverKilo()
	if h.Detected {
		t.Fatalf("DiscoverKilo took the kilo text editor for Kilo Code: %#v", h)
	}
	if !strings.Contains(h.Message, "text editor") {
		t.Fatalf("message = %q, want it to say the executable may be the text editor", h.Message)
	}

	writeFile(t, filepath.Join(home, ".config", "kilo", "plugin", "beacon.ts"), "// "+hooks.KiloManagedPluginMarker, 0o600)
	if h := DiscoverKilo(); h.Detected {
		t.Fatalf("DiscoverKilo counted Beacon's own plugin as Kilo Code: %#v", h)
	}

	// Kilo Code's data directory is a signal only it leaves.
	if err := os.MkdirAll(filepath.Join(home, ".local", "share", "kilo"), 0o755); err != nil {
		t.Fatal(err)
	}
	if h := DiscoverKilo(); !h.Detected {
		t.Fatal("DiscoverKilo missed Kilo Code with its data directory present")
	}
}

func TestDiscoverKiloDetectsTheNpmPackagesExecutable(t *testing.T) {
	testenv.RequirePOSIXExecutableFixtures(t)
	setupKiloDiscovery(t)
	prefix := t.TempDir()
	target := filepath.Join(prefix, "lib", "node_modules", "@kilocode", "cli", "bin", "kilo")
	writeFile(t, target, "#!/bin/sh\necho 0.0.1\n", 0o755)
	bin := filepath.Join(prefix, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(bin, "kilo")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	if h := DiscoverKilo(); !h.Detected {
		t.Fatal("DiscoverKilo missed a kilo linked into the @kilocode/cli package")
	}
}
