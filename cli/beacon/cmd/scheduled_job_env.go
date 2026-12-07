package cmd

import (
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/service"
)

// addJobEnvFlag gives a scheduled command the hidden --job-env flag. A Windows Task Scheduler task
// cannot carry an environment as a plist or a systemd unit does, so a user-mode task names the file
// the install wrote the job's environment to (service.ReadJobEnvFile), and the command sets it
// before anything reads it: before telemetry starts, which reads the opt-out variables, and before
// the inventory scan or the session-store collectors resolve a runtime's directory.
func addJobEnvFlag(c *cobra.Command) {
	c.Flags().String(service.JobEnvFlag, "", "Internal: file holding the scheduled job's environment")
	_ = c.Flags().MarkHidden(service.JobEnvFlag)
}

// applyScheduledJobEnv sets the variables the --job-env file holds, when the command has the flag
// and it is set. A file that cannot be read is reported on stderr and the job goes on with the
// environment it has, as a launchd or systemd job whose unit carried none would.
func applyScheduledJobEnv(cmd *cobra.Command) {
	flag := cmd.Flags().Lookup(service.JobEnvFlag)
	if flag == nil {
		return
	}
	path := strings.TrimSpace(flag.Value.String())
	if path == "" {
		return
	}
	env, err := service.ReadJobEnvFile(path)
	if err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "beacon: scheduled job environment not applied: %v\n", err)
		return
	}
	for name, value := range env {
		if name == "" || strings.ContainsAny(name, "=\x00") {
			continue
		}
		_ = os.Setenv(name, value)
	}
}
