package harness

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
)

// With version probes off, a program found on PATH is still detected but never run: a privileged
// Windows process detecting with another person's PATH must not run what that person can replace.
func TestWithoutVersionProbesDetectsWithoutRunning(t *testing.T) {
	testenv.RequirePOSIXExecutableFixtures(t)
	dir := t.TempDir()
	ran := filepath.Join(dir, "ran")
	program := filepath.Join(dir, "codex")
	script := "#!/bin/sh\n: > '" + ran + "'\necho 'codex-cli 9.9.9'\n"
	if err := os.WriteFile(program, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)

	restore := WithoutVersionProbes()
	var off Harness
	detectExecutable(&off, "codex")
	restore()
	if !off.Detected || off.ExecutablePath != program || off.Version != "unknown" {
		t.Fatalf("without probes: %+v", off)
	}
	if _, err := os.Stat(ran); !os.IsNotExist(err) {
		t.Fatalf("the program was run with version probes off: %v", err)
	}

	var on Harness
	detectExecutable(&on, "codex")
	if on.Version != "codex-cli 9.9.9" {
		t.Fatalf("after restore, version = %q", on.Version)
	}
}
