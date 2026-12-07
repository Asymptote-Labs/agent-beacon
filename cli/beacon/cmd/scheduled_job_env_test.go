package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/service"
)

// A Windows task cannot carry an environment, so it names a file with --job-env; the variables in
// it must be set before the command reads them.
func TestScheduledJobEnvFileIsAppliedBeforeTheCommandRuns(t *testing.T) {
	const name = "BEACON_TEST_JOB_ENV_VALUE"
	t.Setenv(name, "before")
	path := filepath.Join(t.TempDir(), "job.env.json")
	if err := os.WriteFile(path, []byte(`{"env": {"`+name+`": "C:\\Users\\bob\\codex", "BAD=NAME": "x"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	c := &cobra.Command{Use: "job"}
	addJobEnvFlag(c)
	if err := c.Flags().Set(service.JobEnvFlag, path); err != nil {
		t.Fatal(err)
	}
	applyScheduledJobEnv(c)
	if got := os.Getenv(name); got != `C:\Users\bob\codex` {
		t.Fatalf("%s = %q", name, got)
	}

	// A missing file is reported and changes nothing.
	t.Setenv(name, "kept")
	var stderr bytes.Buffer
	c.SetErr(&stderr)
	_ = c.Flags().Set(service.JobEnvFlag, filepath.Join(t.TempDir(), "absent.json"))
	applyScheduledJobEnv(c)
	if os.Getenv(name) != "kept" || !strings.Contains(stderr.String(), "scheduled job environment not applied") {
		t.Fatalf("value = %q, stderr = %q", os.Getenv(name), stderr.String())
	}
}

// Both scheduled commands take the flag, since the Task Scheduler definitions pass it to both.
func TestScheduledCommandsTakeTheJobEnvFlag(t *testing.T) {
	for _, c := range []*cobra.Command{endpointInventoryHeartbeatCmd, endpointSessionsSyncCmd} {
		flag := c.Flags().Lookup(service.JobEnvFlag)
		if flag == nil || !flag.Hidden {
			t.Errorf("%s: --%s missing or not hidden", c.CommandPath(), service.JobEnvFlag)
		}
	}
}
