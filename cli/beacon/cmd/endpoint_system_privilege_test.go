package cmd

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/lifecycle"
)

func TestWithSystemPrivilegeHint(t *testing.T) {
	denied := &fs.PathError{Op: "open", Path: "/var/beacon/hooks/beacon-hooks", Err: fs.ErrPermission}

	err := withSystemPrivilegeHint(denied, false)
	if !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("hint dropped the cause: %v", err)
	}
	for _, want := range []string{denied.Error(), "needs elevated privileges", lifecycle.SystemPrivilegeHint()} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("system permission error %q does not contain %q", err, want)
		}
	}

	wrapped := fmt.Errorf("could not open the session sync lock: %w", denied)
	if got := withSystemPrivilegeHint(wrapped, false); !strings.Contains(got.Error(), lifecycle.SystemPrivilegeHint()) {
		t.Errorf("wrapped permission error got no hint: %v", got)
	}

	other := errors.New("disk full")
	for name, tc := range map[string]struct {
		err      error
		userMode bool
	}{
		"user mode":            {denied, true},
		"not a permission err": {other, false},
		"nil":                  {nil, false},
	} {
		if got := withSystemPrivilegeHint(tc.err, tc.userMode); got != tc.err {
			t.Errorf("%s: got %v, want the error unchanged", name, got)
		}
	}
}

// A one-shot sync that cannot take the sweep lock reports the error and prints no summary: its
// zero counts would read as a clean run.
func TestPerRuntimeSyncPrintsNoSummaryWhenTheLockFails(t *testing.T) {
	newClaudeCommandFixture(t)
	old := endpointSweepLockPath
	t.Cleanup(func() { endpointSweepLockPath = old })
	blocker := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	// A directory that cannot be created, standing in for one the account may not write.
	endpointSweepLockPath = func(bool) string { return filepath.Join(blocker, "state", "session-sweep.lock") }

	out, err := runClaudeSync(t)
	if err == nil || !strings.Contains(err.Error(), "session sync lock") {
		t.Fatalf("err = %v, want the lock error", err)
	}
	if strings.Contains(out, "sync:") {
		t.Fatalf("output = %q, want no summary", out)
	}
}

// Every one-shot per-runtime sync checks whether the sweep ran before it reports a summary.
func TestPerRuntimeSyncCommandsSkipTheSummaryWhenTheSweepDidNotRun(t *testing.T) {
	files, err := filepath.Glob("endpoint_*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") || file == "endpoint_backfill.go" {
			continue
		}
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), "collectUnderSweepLock(") && !strings.Contains(string(data), "sweepDidNotRun(err)") {
			t.Errorf("%s runs a one-shot sync under the sweep lock without checking sweepDidNotRun before reporting", file)
		}
	}
}
