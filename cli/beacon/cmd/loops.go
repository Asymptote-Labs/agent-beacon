package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/spf13/cobra"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/dashboard"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/lifecycle"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/loops"
)

func newLoopsCommand() *cobra.Command {
	var logPath, since string
	var jsonOutput, userMode, systemMode bool
	cmd := &cobra.Command{
		Use:          "loops",
		Short:        "Report repeated failing commands in local agent sessions",
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			start, err := parseTimeFlag("--since", since, time.Now())
			if err != nil {
				return err
			}
			if logPath != "" {
				if _, err := os.Stat(logPath); err != nil {
					return fmt.Errorf("read telemetry: %w", err)
				}
			}
			log := lifecycle.ResolveRuntimeLog(flagsUserMode(userMode, systemMode), logPath)
			reports, skipped, err := dashboard.ReadScanEventsWithDiagnostics(log.EffectiveLogPath)
			if err != nil {
				return err
			}
			if skipped > 0 {
				if _, err := fmt.Fprintf(cmd.ErrOrStderr(), "Warning: skipped %d malformed or oversized log lines; retry-loop results may be incomplete.\n", skipped); err != nil {
					return err
				}
			}
			findings := loops.Detect(reports, start)
			out := cmd.OutOrStdout()
			if jsonOutput {
				return json.NewEncoder(out).Encode(findings)
			}
			if len(findings) == 0 {
				_, err := fmt.Fprintln(out, "No retry loops detected.")
				return err
			}
			for _, f := range findings {
				if _, err := fmt.Fprintf(out, "%s: %q failed %d times in %s (%s)\n", f.SessionID, f.Command, f.Count, f.End.Sub(f.Start), f.Directory); err != nil {
					return err
				}
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&logPath, "log-path", "", "Runtime JSONL log path (default: resolved from config)")
	cmd.Flags().StringVar(&since, "since", "7d", "Start of the reporting window (duration or RFC3339 timestamp)")
	cmd.Flags().BoolVar(&jsonOutput, "json", false, "Print findings as JSON")
	cmd.Flags().BoolVar(&userMode, "user", false, "Use the per-user runtime log")
	cmd.Flags().BoolVar(&systemMode, "system", false, "Use the system runtime log")
	cmd.MarkFlagsMutuallyExclusive("user", "system")
	return cmd
}

func init() {
	rootCmd.AddCommand(newLoopsCommand())
}
