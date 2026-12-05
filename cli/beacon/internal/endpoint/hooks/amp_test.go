package hooks

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
)

// Amp reads user plugins from ~/.config/amp/plugins on every platform, not from an OS-specific
// config directory, so the default must not follow os.UserConfigDir.
func TestAmpPluginPathDefaultsToUserLevel(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	t.Setenv("XDG_CONFIG_HOME", "")

	want := filepath.Join(home, ".config", "amp", "plugins", "beacon.ts")
	for _, level := range []Level{"", LevelUser} {
		got, err := AmpPluginPath(level)
		if err != nil {
			t.Fatalf("AmpPluginPath(%q) returned error: %v", level, err)
		}
		if got != want {
			t.Fatalf("AmpPluginPath(%q) = %q, want %q", level, got, want)
		}
	}
}

func TestAmpPluginPathHonorsXDGConfigHome(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	xdg := filepath.Join(home, "xdg")
	t.Setenv("XDG_CONFIG_HOME", xdg)

	got, err := AmpPluginPath(LevelUser)
	if err != nil {
		t.Fatalf("AmpPluginPath returned error: %v", err)
	}
	if want := filepath.Join(xdg, "amp", "plugins", "beacon.ts"); got != want {
		t.Fatalf("AmpPluginPath = %q, want %q", got, want)
	}
}

// A relative XDG_CONFIG_HOME is invalid by the specification; honoring it would write the plugin
// under whatever directory the installer happened to run from.
func TestAmpPluginPathIgnoresARelativeXDGConfigHome(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	t.Setenv("XDG_CONFIG_HOME", "relative/config")

	got, err := AmpPluginPath(LevelUser)
	if err != nil {
		t.Fatalf("AmpPluginPath returned error: %v", err)
	}
	if want := filepath.Join(home, ".config", "amp", "plugins", "beacon.ts"); got != want {
		t.Fatalf("AmpPluginPath = %q, want %q", got, want)
	}
}

// The project scope is the workspace's .amp/plugins, and XDG_CONFIG_HOME has no bearing on it.
func TestAmpPluginPathProjectLevel(t *testing.T) {
	home := t.TempDir()
	cwd := t.TempDir()
	testenv.SetHome(t, home)
	t.Chdir(cwd)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "xdg"))

	got, err := AmpPluginPath(LevelProject)
	if err != nil {
		t.Fatalf("AmpPluginPath(project) returned error: %v", err)
	}
	if want := filepath.Join(cwd, ".amp", "plugins", "beacon.ts"); got != want {
		t.Fatalf("AmpPluginPath(project) = %q, want %q", got, want)
	}
	if _, err := AmpPluginPath(Level("bogus")); err == nil {
		t.Fatal("AmpPluginPath accepted an unknown level")
	}
}

func TestInstallAmpPluginWritesManagedPlugin(t *testing.T) {
	path := filepath.Join(t.TempDir(), "beacon.ts")
	if err := ampPlugin.install(path, "/tmp/beacon-hooks", "/tmp/runtime.jsonl", "/tmp/config.json"); err != nil {
		t.Fatalf("install returned error: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read installed plugin: %v", err)
	}
	source := string(data)
	if !strings.Contains(source, AmpManagedPluginMarker) {
		t.Fatal("installed plugin is missing the managed marker, so uninstall would refuse to remove it")
	}
	if strings.Contains(source, "__BEACON_") {
		t.Fatalf("installed plugin still contains an unresolved placeholder:\n%s", source)
	}
	argv := piRenderedArgv(t, source)
	want := []string{"/tmp/beacon-hooks", "--platform", "amp", "--log", "/tmp/runtime.jsonl", "--config", "/tmp/config.json"}
	for i, value := range want {
		if i >= len(argv) || argv[i] != value {
			t.Fatalf("rendered argv = %v, want it to begin with %v", argv, want)
		}
	}
	if argv[len(argv)-1] != "amp-event" {
		t.Fatalf("rendered argv ends with %q, want amp-event", argv[len(argv)-1])
	}
	// Amp loads the plugin's default export; the render must leave the module intact.
	if !strings.Contains(source, "export default function beaconPlugin(") {
		t.Fatal("rendered plugin lost its default export")
	}
}

// A plugin of the operator's own at the same path is theirs: install refuses it and uninstall
// leaves it alone.
func TestAmpPluginLeavesAnUnmanagedFileAlone(t *testing.T) {
	path := filepath.Join(t.TempDir(), "beacon.ts")
	mine := "export default function (amp) {}\n"
	if err := os.WriteFile(path, []byte(mine), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := ampPlugin.install(path, "/tmp/beacon-hooks", "/tmp/runtime.jsonl", ""); err == nil {
		t.Fatal("install overwrote an unmanaged plugin")
	}
	removed, err := ampPlugin.remove(path)
	if err != nil || removed {
		t.Fatalf("remove(unmanaged) = %v, %v; want false, nil", removed, err)
	}
	data, _ := os.ReadFile(path)
	if string(data) != mine {
		t.Fatal("the operator's plugin was changed")
	}
}

func TestAmpPluginRemoveTakesOnlyItsOwnFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "beacon.ts")
	if removed, err := ampPlugin.remove(path); err != nil || removed {
		t.Fatalf("remove(absent) = %v, %v; want false, nil", removed, err)
	}
	if err := ampPlugin.install(path, "/tmp/beacon-hooks", "/tmp/runtime.jsonl", ""); err != nil {
		t.Fatal(err)
	}
	if removed, err := ampPlugin.remove(path); err != nil || !removed {
		t.Fatalf("remove(managed) = %v, %v; want true, nil", removed, err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("managed plugin still present after remove: %v", err)
	}
}

// A marker alone is not an install: a plugin that spawns a binary no longer there records nothing.
func TestAmpStatusRequiresAReachableBinary(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "beacon.ts")
	binary := filepath.Join(dir, "beacon-hooks")
	if err := ampPlugin.install(path, binary, filepath.Join(dir, "runtime.jsonl"), ""); err != nil {
		t.Fatal(err)
	}
	status := ampStatusFromRuntime(runtimeStatus{Installed: true, BinaryPath: binary, ConfigPath: path})
	if status.Installed {
		t.Fatal("reported installed while the binary the plugin spawns does not exist")
	}
	if err := os.WriteFile(binary, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	status = ampStatusFromRuntime(runtimeStatus{Installed: true, BinaryPath: binary, ConfigPath: path})
	if !status.Installed || status.PluginPath != path {
		t.Fatalf("status = %+v, want installed at %s", status, path)
	}
}

// The marker distinguishes an Amp plugin from every Pi-family extension Beacon writes.
func TestAmpPluginMarkerIsItsOwn(t *testing.T) {
	if AmpManagedPluginMarker != "beacon-managed-amp-plugin:v1" {
		t.Fatalf("AmpManagedPluginMarker changed to %q; installed plugins would stop being recognized", AmpManagedPluginMarker)
	}
	for _, other := range []string{PiManagedExtensionMarker, OmpManagedExtensionMarker, PrimeManagedExtensionMarker, OmoManagedExtensionMarker} {
		if strings.Contains(other, AmpManagedPluginMarker) || strings.Contains(AmpManagedPluginMarker, other) {
			t.Fatalf("Amp marker %q overlaps %q", AmpManagedPluginMarker, other)
		}
	}
}

func TestAmpEmbeddedPluginMatchesRootSource(t *testing.T) {
	embedded, err := os.ReadFile(ampEmbeddedPluginSourcePath())
	if err != nil {
		t.Fatalf("read embedded plugin source: %v", err)
	}
	root, err := os.ReadFile(ampRootPluginSourcePath())
	if err != nil {
		t.Fatalf("read root plugin source: %v", err)
	}
	if string(embedded) != string(root) {
		t.Fatal("embedded Amp plugin drifted from plugins/amp-beacon/src/beacon.ts; run `bun run sync` in plugins/amp-beacon")
	}
}
