package harness

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/hooks"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
)

func TestDiscoverCursorRecognizesManagedEnterpriseHooksWithoutFalseDetection(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	t.Setenv("PATH", t.TempDir())

	dir := t.TempDir()
	managedPath := filepath.Join(dir, "Cursor", "hooks.json")
	binaryPath := filepath.Join(dir, "system", "hooks", "beacon-hooks")
	t.Cleanup(hooks.ReplaceCursorManagedForTests(managedPath, binaryPath))

	if _, err := hooks.InstallCursorManaged(filepath.Join(dir, "runtime.jsonl")); err != nil {
		t.Fatalf("InstallCursorManaged: %v", err)
	}

	// Account without Cursor installed must NOT be marked Detected just from enterprise hooks.
	uninstalled := DiscoverCursor()
	if uninstalled.Detected {
		t.Fatalf("DiscoverCursor().Detected = true without Cursor installed: %+v", uninstalled)
	}

	// Once ~/.cursor exists (even with ~/.cursor/hooks.json removed by managed install), discovery
	// detects Cursor and reports TelemetryEnabled via the managed enterprise hooks file.
	if err := os.MkdirAll(filepath.Join(home, ".cursor"), 0o755); err != nil {
		t.Fatal(err)
	}
	installed := DiscoverCursor()
	if !installed.Detected {
		t.Fatalf("DiscoverCursor().Detected = false with ~/.cursor present: %+v", installed)
	}
	if installed.TelemetryStatus != TelemetryEnabled || installed.ConfigPath != managedPath {
		t.Fatalf("DiscoverCursor() = %+v, want TelemetryEnabled at %q", installed, managedPath)
	}
}
