package harness

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/hooks"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
)

func setupAmpDiscovery(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	testenv.SetHome(t, home)
	t.Setenv("PATH", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", "")
	return home
}

func writeAmpPlugin(t *testing.T, home, contents string) {
	t.Helper()
	path := filepath.Join(home, ".config", "amp", "plugins", "beacon.ts")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(contents), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestDiscoverAmpReportsNothingWithoutAmp(t *testing.T) {
	setupAmpDiscovery(t)
	h := DiscoverAmp()
	if h.Detected {
		t.Fatalf("DiscoverAmp detected Amp with no executable and no settings directory: %#v", h)
	}
	if h.TelemetryStatus != TelemetryMissing {
		t.Fatalf("telemetry status = %q, want missing", h.TelemetryStatus)
	}
}

func writeFile(t *testing.T, path, contents string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(contents), mode); err != nil {
		t.Fatal(err)
	}
}

func TestDiscoverAmpDetectsItsSettingsFile(t *testing.T) {
	home := setupAmpDiscovery(t)
	writeFile(t, filepath.Join(home, ".config", "amp", "settings.json"), "{}", 0o644)
	if h := DiscoverAmp(); !h.Detected {
		t.Fatal("DiscoverAmp missed Amp's settings.json")
	}
}

// The amp text editor keeps config.yml in the same ~/.config/amp directory. That directory alone,
// or an `amp` on PATH that is not Sourcegraph's, must not read as Amp, or auto install would write a
// plugin into the editor's config.
func TestDiscoverAmpIgnoresTheAmpTextEditor(t *testing.T) {
	testenv.RequirePOSIXExecutableFixtures(t)
	home := setupAmpDiscovery(t)
	writeFile(t, filepath.Join(home, ".config", "amp", "config.yml"), "theme: solarized\n", 0o644)
	bin := filepath.Join(t.TempDir(), "bin")
	writeFile(t, filepath.Join(bin, "amp"), "#!/bin/sh\necho amp 0.7.1\n", 0o755)
	t.Setenv("PATH", bin)
	h := DiscoverAmp()
	if h.Detected {
		t.Fatalf("DiscoverAmp took the amp text editor for Sourcegraph Amp: %#v", h)
	}
	if !strings.Contains(h.Message, "text editor") {
		t.Fatalf("message = %q, want it to say the executable may be the text editor", h.Message)
	}
}

func TestDiscoverAmpDetectsTheInstallersExecutable(t *testing.T) {
	testenv.RequirePOSIXExecutableFixtures(t)
	home := setupAmpDiscovery(t)
	bin := filepath.Join(home, ".amp", "bin")
	writeFile(t, filepath.Join(bin, "amp"), "#!/bin/sh\necho 0.0.1\n", 0o755)
	t.Setenv("PATH", bin)
	if h := DiscoverAmp(); !h.Detected {
		t.Fatal("DiscoverAmp missed an amp in the installer's ~/.amp/bin")
	}
}

func TestDiscoverAmpDetectsTheNpmPackagesExecutable(t *testing.T) {
	testenv.RequirePOSIXExecutableFixtures(t)
	setupAmpDiscovery(t)
	prefix := t.TempDir()
	target := filepath.Join(prefix, "lib", "node_modules", "@sourcegraph", "amp", "dist", "main.js")
	writeFile(t, target, "#!/bin/sh\necho 0.0.1\n", 0o755)
	bin := filepath.Join(prefix, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(bin, "amp")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	if h := DiscoverAmp(); !h.Detected {
		t.Fatal("DiscoverAmp missed an amp linked into the @sourcegraph/amp package")
	}
}

func TestDiscoverAmpReportsAManagedPluginAsEnabled(t *testing.T) {
	home := setupAmpDiscovery(t)
	writeAmpPlugin(t, home, "// "+hooks.AmpManagedPluginMarker+"\nexport default function () {}\n")
	h := DiscoverAmp()
	if !h.Detected || h.TelemetryStatus != TelemetryEnabled {
		t.Fatalf("DiscoverAmp = %#v, want detected and enabled", h)
	}
}

func TestDiscoverAmpReportsAnUnmanagedPluginAsDisabled(t *testing.T) {
	home := setupAmpDiscovery(t)
	writeAmpPlugin(t, home, "export default function () {}\n")
	if h := DiscoverAmp(); h.TelemetryStatus != TelemetryDisabled {
		t.Fatalf("telemetry status = %q, want disabled", h.TelemetryStatus)
	}
}

// A Pi-family extension's marker at Amp's path is not an Amp install.
func TestDiscoverAmpDoesNotAcceptASiblingsMarker(t *testing.T) {
	home := setupAmpDiscovery(t)
	writeAmpPlugin(t, home, "// "+hooks.PiManagedExtensionMarker+"\n")
	if h := DiscoverAmp(); h.TelemetryStatus == TelemetryEnabled {
		t.Fatal("DiscoverAmp reported Pi's extension as an Amp install")
	}
}
