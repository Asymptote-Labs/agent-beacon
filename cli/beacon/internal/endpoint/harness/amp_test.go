package harness

import (
	"os"
	"path/filepath"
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

func TestDiscoverAmpDetectsTheSettingsDirectory(t *testing.T) {
	home := setupAmpDiscovery(t)
	if err := os.MkdirAll(filepath.Join(home, ".config", "amp"), 0o755); err != nil {
		t.Fatal(err)
	}
	if h := DiscoverAmp(); !h.Detected {
		t.Fatal("DiscoverAmp missed an Amp settings directory")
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
