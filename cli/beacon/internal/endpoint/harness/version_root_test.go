package harness

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
)

// As root (sudo beacon endpoint install|status|doctor) a CLI found on the PATH sudo kept must not
// be run for its version when another account could have replaced it.
func TestCommandVersionAsRootSkipsAProgramAnotherAccountControls(t *testing.T) {
	testenv.RequirePOSIXExecutableFixtures(t)
	dir := t.TempDir()
	marker := filepath.Join(dir, "ran")
	program := filepath.Join(dir, "agent")
	script := "#!/bin/sh\ntouch '" + marker + "'\necho 1.2.3\n"
	if err := os.WriteFile(program, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() == 0 {
		// Run as root the temp directory is root's, so make the program another account's.
		if err := os.Chown(program, 4242, 4242); err != nil {
			t.Fatal(err)
		}
	}

	old := runningAsRoot
	t.Cleanup(func() { runningAsRoot = old })

	runningAsRoot = func() bool { return true }
	if got := commandVersion(program); got != "unknown" {
		t.Fatalf("commandVersion as root = %q, want unknown", got)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("the program ran as root")
	}

	runningAsRoot = func() bool { return false }
	if got := commandVersion(program); got != "1.2.3" {
		t.Fatalf("commandVersion as an ordinary account = %q, want 1.2.3", got)
	}
}

func TestCommandVersionKeepsStdoutAndDropsStderr(t *testing.T) {
	testenv.RequirePOSIXExecutableFixtures(t)
	dir := t.TempDir()
	program := filepath.Join(dir, "gemini")
	script := "#!/bin/sh\necho 'Error reading general.preferredEditor: nvim' >&2\necho 0.51.0\n"
	if err := os.WriteFile(program, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	lines := filepath.Join(dir, "cursor")
	if err := os.WriteFile(lines, []byte("#!/bin/sh\necho 3.29.9\necho abcdef\necho arm64\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	fail := filepath.Join(dir, "fail")
	if err := os.WriteFile(fail, []byte("#!/bin/sh\necho 9.9.9\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	stderrOnly := filepath.Join(dir, "stderr-only")
	if err := os.WriteFile(stderrOnly, []byte("#!/bin/sh\necho 1.2.3 >&2\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	old := runningAsRoot
	t.Cleanup(func() { runningAsRoot = old })
	runningAsRoot = func() bool { return false }

	if got := commandVersion(program); got != "0.51.0" {
		t.Fatalf("commandVersion = %q, want 0.51.0", got)
	}
	if got := commandVersion(lines); got != "3.29.9\nabcdef\narm64" {
		t.Fatalf("commandVersion = %q, want the whole stdout", got)
	}
	if got := commandVersion(fail); got != "unknown" {
		t.Fatalf("commandVersion on a failed program = %q, want unknown", got)
	}
	if got := commandVersion(stderrOnly); got != "unknown" {
		t.Fatalf("commandVersion with only stderr = %q, want unknown", got)
	}
}
