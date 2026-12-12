package hooks

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
)

func TestInstallKiloPluginWritesManagedPlugin(t *testing.T) {
	path := filepath.Join(t.TempDir(), "beacon.ts")
	if err := installKiloPlugin(path, "/tmp/beacon-hooks", "/tmp/runtime.jsonl", "/tmp/config.json"); err != nil {
		t.Fatalf("installKiloPlugin returned error: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read plugin: %v", err)
	}
	text := string(data)
	// Only the values the installer substitutes are asserted; the template itself is guarded by
	// TestOpenCodeEmbeddedPluginMatchesRootSource, since Kilo renders the OpenCode template.
	for _, want := range []string{
		KiloManagedPluginMarker,
		`const beaconArgv: string[] = ["/tmp/beacon-hooks","--platform","kilo","--log","/tmp/runtime.jsonl","--config","/tmp/config.json","kilo-event"]`,
		// The rebrand must be complete: no OpenCode naming may survive into a Kilo plugin.
		"beacon.kilo.cleanupSession",
		"BEACON_KILO_DEBUG",
		"kilo-plugin-debug.log",
		"beacon-kilo-plugin",
		"beacon.kilo.testSender",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("plugin missing %q:\\n%s", want, text)
		}
	}
	if strings.Contains(strings.ToLower(text), "opencode") {
		t.Fatalf("kilo plugin still mentions opencode:\n%s", text)
	}
}

func TestInstallKiloPluginRefusesToOverwriteUnmanagedPlugin(t *testing.T) {
	path := filepath.Join(t.TempDir(), "beacon.ts")
	original := "export const UserPlugin = async () => ({})"
	if err := os.WriteFile(path, []byte(original), 0644); err != nil {
		t.Fatal(err)
	}
	err := installKiloPlugin(path, "/tmp/beacon-hooks", "/tmp/runtime.jsonl", "/tmp/config.json")
	if err == nil {
		t.Fatal("install overwrote an unmanaged plugin")
	}
	data, readErr := os.ReadFile(path)
	if readErr != nil || string(data) != original {
		t.Fatalf("unmanaged plugin changed: err=%v body=%q", readErr, data)
	}
}

func TestRenderKiloPluginRejectsUnresolvedPlaceholders(t *testing.T) {
	_, err := renderKiloPluginTemplate("__BEACON_UNKNOWN__", "/tmp/beacon-hooks", "/tmp/runtime.jsonl", "/tmp/config.json")
	if err == nil {
		t.Fatal("expected unresolved placeholder error")
	}
}

func TestRenderKiloPluginRejectsLeftoverOpenCodeNaming(t *testing.T) {
	// A template edit that adds an OpenCode mention the rebrand does not know about must fail
	// loudly here instead of shipping a Kilo plugin that still calls itself OpenCode.
	_, err := renderKiloPluginTemplate(opencodePluginTemplate+"\n// opencode", "/tmp/beacon-hooks", "/tmp/runtime.jsonl", "/tmp/config.json")
	if err == nil {
		t.Fatal("expected leftover opencode error")
	}
}

func TestRemoveKiloPluginOnlyRemovesManagedPlugin(t *testing.T) {
	dir := t.TempDir()
	userPlugin := filepath.Join(dir, "user.ts")
	if err := os.WriteFile(userPlugin, []byte("export const UserPlugin = async () => ({})"), 0644); err != nil {
		t.Fatalf("write user plugin: %v", err)
	}
	changed, err := removeKiloPlugin(userPlugin)
	if err != nil {
		t.Fatalf("removeKiloPlugin returned error: %v", err)
	}
	if changed {
		t.Fatal("user plugin should not be removed")
	}
	if _, err := os.Stat(userPlugin); err != nil {
		t.Fatalf("user plugin was removed: %v", err)
	}

	managed := filepath.Join(dir, "beacon.ts")
	if err := installKiloPlugin(managed, "/tmp/beacon-hooks", "/tmp/runtime.jsonl", "/tmp/config.json"); err != nil {
		t.Fatalf("installKiloPlugin returned error: %v", err)
	}
	changed, err = removeKiloPlugin(managed)
	if err != nil {
		t.Fatalf("removeKiloPlugin returned error: %v", err)
	}
	if !changed {
		t.Fatal("expected managed plugin removal")
	}
	if _, err := os.Stat(managed); !os.IsNotExist(err) {
		t.Fatalf("managed plugin still exists or unexpected error: %v", err)
	}
}

func TestKiloStatusWarnsWhenHookBinaryMissing(t *testing.T) {
	status := kiloStatusFromRuntime(runtimeStatus{
		Installed:  true,
		BinaryPath: filepath.Join(t.TempDir(), "missing-beacon-hooks"),
		ConfigPath: "/tmp/beacon.ts",
		Message:    "Kilo Code endpoint hooks are installed",
	}, LevelUser)
	if status.Installed {
		t.Fatal("status should not be fully installed when hook binary is missing")
	}
}

func TestKiloStatusReportsPureModeAsNotInstalled(t *testing.T) {
	t.Setenv("KILO_PURE", "1")
	status := kiloStatusFromRuntime(runtimeStatus{
		Installed:  true,
		BinaryPath: filepath.Join(t.TempDir(), "beacon-hooks"),
		ConfigPath: "/tmp/beacon.ts",
		Message:    "Kilo Code endpoint hooks are installed",
	}, LevelUser)
	if status.Installed {
		t.Fatal("status should not be installed when KILO_PURE=1 disables all external plugins")
	}
	if !strings.Contains(status.Message, "KILO_PURE=1") {
		t.Fatalf("status message = %q, want it to name KILO_PURE=1", status.Message)
	}
}

func TestKiloInstalledUsesManagedMarker(t *testing.T) {
	path := filepath.Join(t.TempDir(), "beacon.ts")
	if err := os.WriteFile(path, []byte("BEACON_ENDPOINT_MODE=1 kilo-event"), 0644); err != nil {
		t.Fatalf("write unmarked plugin: %v", err)
	}
	if isKiloInstalledAt(path) {
		t.Fatal("unmarked plugin should not be detected as installed")
	}
	if err := os.Remove(path); err != nil {
		t.Fatalf("remove unmarked plugin: %v", err)
	}
	if err := installKiloPlugin(path, "/tmp/beacon-hooks", "/tmp/runtime.jsonl", "/tmp/config.json"); err != nil {
		t.Fatalf("installKiloPlugin returned error: %v", err)
	}
	if !isKiloInstalledAt(path) {
		t.Fatal("managed plugin should be detected by marker")
	}
}

func mustKiloPluginPath(t *testing.T, level Level) string {
	t.Helper()
	path, err := kiloPluginPath(level)
	if err != nil {
		t.Fatalf("kiloPluginPath returned error: %v", err)
	}
	return path
}

// Kilo roots its config directory at $XDG_CONFIG_HOME/kilo when that is set. An install that wrote
// ~/.config/kilo/plugin would report success while Kilo loaded plugins from the moved directory.
func TestKiloPluginPathHonorsXDGConfigHome(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	t.Setenv("KILO_CONFIG_DIR", "")
	project := t.TempDir()
	t.Chdir(project)
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}

	xdg := filepath.Join(t.TempDir(), "xdg")
	for name, tc := range map[string]struct{ value, want string }{
		"absolute": {xdg, filepath.Join(xdg, "kilo", "plugin", "beacon.ts")},
		"relative": {"rel-xdg", filepath.Join(cwd, "rel-xdg", "kilo", "plugin", "beacon.ts")},
		"empty":    {"", filepath.Join(home, ".config", "kilo", "plugin", "beacon.ts")},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("XDG_CONFIG_HOME", tc.value)
			if got := mustKiloPluginPath(t, LevelUser); got != tc.want {
				t.Fatalf("user plugin path = %q, want %q", got, tc.want)
			}
			// The project plugin never moves.
			if got, want := mustKiloPluginPath(t, LevelProject), filepath.Join(cwd, ".kilo", "plugin", "beacon.ts"); got != want {
				t.Fatalf("project plugin path = %q, want %q", got, want)
			}
		})
	}

	// The status check goes through the same resolver as the installer.
	t.Setenv("XDG_CONFIG_HOME", xdg)
	want := filepath.Join(xdg, "kilo", "plugin", "beacon.ts")
	if err := os.MkdirAll(filepath.Dir(want), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(want, []byte("// "+KiloManagedPluginMarker), 0600); err != nil {
		t.Fatal(err)
	}
	opts := KiloOptions{Level: LevelUser, UserMode: true}
	if status := KiloHookStatus(opts); status.PluginPath != want {
		t.Fatalf("KiloHookStatus plugin path = %q, want %q", status.PluginPath, want)
	}
	if !IsKiloInstalled(opts) {
		t.Fatalf("IsKiloInstalled = false for a managed plugin at %q", want)
	}
}

// KILO_CONFIG_DIR adds a config directory Kilo reads after the default, so the plugin Beacon
// manages moves there -- and Kilo trims trailing newlines from the variable.
func TestKiloPluginPathHonorsKiloConfigDir(t *testing.T) {
	testenv.SetHome(t, t.TempDir())
	t.Chdir(t.TempDir())
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	xdg := filepath.Join(t.TempDir(), "xdg")
	t.Setenv("XDG_CONFIG_HOME", xdg)
	custom := filepath.Join(t.TempDir(), "kilo-config")
	for name, tc := range map[string]struct{ value, want string }{
		"absolute":         {custom, filepath.Join(custom, "plugin", "beacon.ts")},
		"relative":         {"rel-config", filepath.Join(cwd, "rel-config", "plugin", "beacon.ts")},
		"trailing-newline": {custom + "\n", filepath.Join(custom, "plugin", "beacon.ts")},
		"empty":            {"", filepath.Join(xdg, "kilo", "plugin", "beacon.ts")},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("KILO_CONFIG_DIR", tc.value)
			if got := mustKiloPluginPath(t, LevelUser); got != tc.want {
				t.Fatalf("user plugin path = %q, want %q", got, tc.want)
			}
		})
	}
}

// With KILO_CONFIG_DIR set, Beacon manages the plugin under it, but a copy an earlier Beacon (or an
// install run without the variable) wrote to the default directory still loads alongside it --
// Kilo reads both directories, so every event would arrive twice. Install removes the stale copy;
// uninstall removes it too.
func TestKiloRemovesDefaultDirCopyOnInstallAndUninstall(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Chdir(t.TempDir())
	defaultCopy := filepath.Join(home, ".config", "kilo", "plugin", "beacon.ts")
	if err := os.MkdirAll(filepath.Dir(defaultCopy), 0755); err != nil {
		t.Fatal(err)
	}
	if err := installKiloPlugin(defaultCopy, "/old/beacon-hooks", "/tmp/runtime.jsonl", "/tmp/config.json"); err != nil {
		t.Fatal(err)
	}
	custom := filepath.Join(t.TempDir(), "custom")
	t.Setenv("KILO_CONFIG_DIR", custom)
	opts := KiloOptions{Level: LevelUser, LogPath: filepath.Join(home, "runtime.jsonl"), UserMode: true}

	status, err := InstallKilo(opts)
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(custom, "plugin", "beacon.ts"); !status.Installed || status.PluginPath != want || status.DefaultPluginPath != defaultCopy {
		t.Fatalf("install = %+v, want installed at %s and %s reported", status, want, defaultCopy)
	}
	if _, err := os.Stat(defaultCopy); !os.IsNotExist(err) {
		t.Fatalf("install left %s, which Kilo loads alongside the managed copy and double-reports", defaultCopy)
	}

	if status, err = UninstallKilo(opts); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(status.PluginPath); !os.IsNotExist(err) {
		t.Fatalf("uninstall left %s: %v", status.PluginPath, err)
	}
}

// KILO_CONFIG_DIR may name the default directory under another spelling. The plugin Beacon manages
// there is then the same file, and uninstall must not treat it as a second copy.
func TestKiloDefaultDirAliasIsNotASecondCopy(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Chdir(t.TempDir())
	defaultDir := filepath.Join(home, ".config", "kilo")
	if err := os.MkdirAll(defaultDir, 0755); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(defaultDir, alias); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	t.Setenv("KILO_CONFIG_DIR", alias)
	status, err := InstallKilo(KiloOptions{Level: LevelUser, LogPath: filepath.Join(home, "runtime.jsonl"), UserMode: true})
	if err != nil {
		t.Fatal(err)
	}
	if !status.Installed || status.DefaultPluginPath != "" {
		t.Fatalf("install through an alias of the default directory = %+v", status)
	}
}
