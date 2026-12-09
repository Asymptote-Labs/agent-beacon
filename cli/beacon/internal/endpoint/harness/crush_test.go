package harness

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
)

func TestCrushDataDirFollowsCrush(t *testing.T) {
	home := t.TempDir()
	t.Setenv("CRUSH_GLOBAL_DATA", "")
	t.Setenv("XDG_DATA_HOME", "")
	t.Setenv("LOCALAPPDATA", filepath.Join(home, "local"))
	want := filepath.Join(home, ".local", "share", "crush")
	if runtime.GOOS == "windows" {
		want = filepath.Join(home, "local", "crush")
	}
	if got := crushDataDirForHome(home); got != want {
		t.Fatalf("default = %s, want %s", got, want)
	}
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, "xdg"))
	if got := crushDataDirForHome(home); got != filepath.Join(home, "xdg", "crush") {
		t.Fatalf("XDG_DATA_HOME = %s", got)
	}
	t.Setenv("CRUSH_GLOBAL_DATA", filepath.Join(home, "data"))
	if got := crushDataDirForHome(home); got != filepath.Join(home, "data") {
		t.Fatalf("CRUSH_GLOBAL_DATA = %s", got)
	}
}

func TestDiscoverCrushFromItsDataDirectory(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	t.Setenv("PATH", t.TempDir())
	t.Setenv("CRUSH_GLOBAL_CONFIG", "")
	t.Setenv("CRUSH_GLOBAL_DATA", filepath.Join(home, "data"))
	t.Setenv("XDG_CONFIG_HOME", "")

	if got := DiscoverCrush(); got.Detected || got.TelemetryStatus != TelemetryMissing {
		t.Fatalf("nothing on disk: detected=%t status=%s", got.Detected, got.TelemetryStatus)
	}
	if err := os.MkdirAll(filepath.Join(home, "data"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "data", "projects.json"), []byte(`{"projects":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := DiscoverCrush(); !got.Detected {
		t.Fatal("projects.json in the data directory did not count as Crush being present")
	}
	config := filepath.Join(home, ".config", "crush", "crush.json")
	if err := os.MkdirAll(filepath.Dir(config), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(config, []byte(`{"options": {}, // no
}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := DiscoverCrush(); got.TelemetryStatus != TelemetryMisconfigured || got.ConfigPath != config {
		t.Fatalf("JSONC config: status=%s path=%s, want misconfigured at %s", got.TelemetryStatus, got.ConfigPath, config)
	}
	if err := os.WriteFile(config, []byte(`{"options": {}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := DiscoverCrush(); got.TelemetryStatus != TelemetryDisabled {
		t.Fatalf("config without hooks: %s, want disabled", got.TelemetryStatus)
	}
}
