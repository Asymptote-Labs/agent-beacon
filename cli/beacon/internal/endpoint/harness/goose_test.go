package harness

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/hooks"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
)

func setupGooseDiscovery(t *testing.T) (home, work string) {
	t.Helper()
	home = t.TempDir()
	work = t.TempDir()
	testenv.SetHome(t, home)
	t.Chdir(work)
	t.Setenv("PATH", t.TempDir())
	t.Setenv("GOOSE_PATH_ROOT", "")
	origSystem := gooseSystemDesktopPaths
	gooseSystemDesktopPaths = func() []string { return nil }
	t.Cleanup(func() { gooseSystemDesktopPaths = origSystem })
	return home, work
}

func TestDiscoverGooseNotDetectedByDefault(t *testing.T) {
	home, _ := setupGooseDiscovery(t)
	h := DiscoverGoose()
	if h.Detected {
		t.Fatalf("DiscoverGoose().Detected = true on empty machine: %#v", h)
	}
	if h.Name != "goose" || h.DisplayName != "goose" || h.Capability != "hooks" {
		t.Fatalf("DiscoverGoose() identity = %#v", h)
	}
	wantPath := filepath.Join(home, ".agents", "plugins", "beacon-endpoint", "hooks", "hooks.json")
	if h.ConfigPath != wantPath {
		t.Fatalf("ConfigPath = %q, want %q", h.ConfigPath, wantPath)
	}
	if h.TelemetryStatus != TelemetryMissing {
		t.Fatalf("TelemetryStatus = %q, want %q", h.TelemetryStatus, TelemetryMissing)
	}
}

func TestDiscoverGooseDetectsConfigYAMLAndHonorsPathRoot(t *testing.T) {
	home, _ := setupGooseDiscovery(t)

	cfgPath := hooks.GooseConfigPathForHome(home)
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, []byte("GOOSE_PROVIDER: anthropic\n"), 0644); err != nil {
		t.Fatal(err)
	}
	h := DiscoverGoose()
	if !h.Detected || h.TelemetryStatus != TelemetryMissing {
		t.Fatalf("DiscoverGoose() with config.yaml = %#v, want detected + missing", h)
	}

	// Absolute GOOSE_PATH_ROOT relocates both config.yaml and plugins dir.
	customRoot := t.TempDir()
	t.Setenv("GOOSE_PATH_ROOT", customRoot)
	h = DiscoverGoose()
	wantCustom := filepath.Join(customRoot, ".agents", "plugins", "beacon-endpoint", "hooks", "hooks.json")
	if h.ConfigPath != wantCustom {
		t.Fatalf("ConfigPath with GOOSE_PATH_ROOT = %q, want %q", h.ConfigPath, wantCustom)
	}
	if h.Detected {
		t.Fatalf("DiscoverGoose() should not detect default config.yaml when GOOSE_PATH_ROOT is set: %#v", h)
	}

	// Relative GOOSE_PATH_ROOT is ignored.
	t.Setenv("GOOSE_PATH_ROOT", "relative/path")
	h = DiscoverGoose()
	if !h.Detected {
		t.Fatalf("DiscoverGoose() did not ignore relative GOOSE_PATH_ROOT: %#v", h)
	}
}

func TestDiscoverGooseDetectsBinaryOnPath(t *testing.T) {
	testenv.RequirePOSIXExecutableFixtures(t)
	setupGooseDiscovery(t)

	binDir := t.TempDir()
	t.Setenv("PATH", binDir)
	gooseBin := filepath.Join(binDir, "goose")
	if err := os.WriteFile(gooseBin, []byte("#!/bin/sh\necho goose 1.0.0\n"), 0755); err != nil {
		t.Fatal(err)
	}

	h := DiscoverGoose()
	if !h.Detected || h.ExecutablePath != gooseBin || h.Version != "goose 1.0.0" {
		t.Fatalf("DiscoverGoose() = %#v, want goose binary detected", h)
	}
}

func TestDiscoverGooseDetectsDesktopApp(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("macOS .app bundle test")
	}
	home, _ := setupGooseDiscovery(t)
	appDir := filepath.Join(home, "Applications", "Goose.app", "Contents")
	if err := os.MkdirAll(appDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(appDir, "Info.plist"), []byte("<plist/>"), 0644); err != nil {
		t.Fatal(err)
	}

	h := DiscoverGoose()
	if !h.Detected || h.ExecutablePath != filepath.Join(home, "Applications", "Goose.app") {
		t.Fatalf("DiscoverGoose() with desktop app = %#v", h)
	}
}

func TestDiscoverGooseReportsDisabledPluginAndShadowing(t *testing.T) {
	home, work := setupGooseDiscovery(t)

	// Write a valid Beacon goose hooks.json at user scope.
	userHooks := filepath.Join(home, ".agents", "plugins", "beacon-endpoint", "hooks", "hooks.json")
	if err := os.MkdirAll(filepath.Dir(userHooks), 0755); err != nil {
		t.Fatal(err)
	}
	body := `{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"'/tmp/beacon-hooks' --platform goose --log '/tmp/runtime.jsonl' session-start","timeout":10}]}]}}`
	if err := os.WriteFile(userHooks, []byte(body), 0644); err != nil {
		t.Fatal(err)
	}

	h := DiscoverGoose()
	if !h.Detected || h.TelemetryStatus != TelemetryEnabled {
		t.Fatalf("DiscoverGoose() installed = %#v, want detected + enabled", h)
	}

	// Disable via disabledPlugins in user settings.json.
	userSettings := filepath.Join(home, ".config", "goose", "settings.json")
	if err := os.MkdirAll(filepath.Dir(userSettings), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(userSettings, []byte(`{"disabledPlugins":["beacon-endpoint"]}`), 0644); err != nil {
		t.Fatal(err)
	}
	h = DiscoverGoose()
	if h.TelemetryStatus != TelemetryDisabled || !strings.Contains(h.Message, "disabled") {
		t.Fatalf("DiscoverGoose() disabled = %#v, want disabled status and message", h)
	}

	// Remove disabledPlugins, add a non-Beacon project plugin that shadows user scope.
	if err := os.Remove(userSettings); err != nil {
		t.Fatal(err)
	}
	projectHooks := filepath.Join(work, ".agents", "plugins", "beacon-endpoint", "hooks", "hooks.json")
	if err := os.MkdirAll(filepath.Dir(projectHooks), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(projectHooks, []byte(`{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"echo shadow"}]}]}}`), 0644); err != nil {
		t.Fatal(err)
	}
	h = DiscoverGoose()
	if h.TelemetryStatus != TelemetryMisconfigured || !strings.Contains(h.Message, "shadowed") {
		t.Fatalf("DiscoverGoose() shadowed = %#v, want misconfigured + shadowed message", h)
	}
}

// pressly/goose, the database-migration CLI, is a common `goose` on a Go developer's PATH. It must
// not count as Block's goose, or a default install writes goose hooks nobody asked for.
func TestIsPresslyGooseVersion(t *testing.T) {
	for version, want := range map[string]bool{
		"goose version: v3.24.1\n": true,
		"goose version:v3.11.0":    true,
		"1.15.0":                   false,
		" 1.9.3":                   false,
		"unknown":                  false,
		"":                         false,
	} {
		if got := isPresslyGooseVersion(version); got != want {
			t.Errorf("isPresslyGooseVersion(%q) = %v, want %v", version, got, want)
		}
	}
}

// Without version probes (SYSTEM detecting in a person's profile with their PATH), a goose on PATH
// cannot be told from pressly/goose, so only goose's own app, config or hooks count.
func TestDiscoverGooseIgnoresPathWithoutVersionProbes(t *testing.T) {
	testenv.RequirePOSIXExecutableFixtures(t)
	setupGooseDiscovery(t)
	binDir := t.TempDir()
	t.Setenv("PATH", binDir)
	if err := os.WriteFile(filepath.Join(binDir, "goose"), []byte("#!/bin/sh\necho 'goose version: v3.24.0'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	restore := WithoutVersionProbes()
	defer restore()
	if h := DiscoverGoose(); h.Detected {
		t.Fatalf("DiscoverGoose() = %#v, want a goose found only on PATH not detected without version probes", h)
	}
}
