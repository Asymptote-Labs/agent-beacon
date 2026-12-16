package cmd

import (
	"fmt"
	"io"
	"os"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/contextbrief"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/lifecycle"
	"github.com/spf13/cobra"
)

func newContextCommand() *cobra.Command {
	cmd := &cobra.Command{Use: "context", Short: "Preview recent repository activity for a new agent session"}
	var project, logPath, since string
	var userMode, systemMode bool
	preview := &cobra.Command{
		Use:          "preview",
		Short:        "Print a brief from the local runtime log without sending it to an agent",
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
			brief, err := contextbrief.Preview(log.EffectiveLogPath, project, start)
			if err != nil {
				return err
			}
			_, err = io.WriteString(cmd.OutOrStdout(), brief)
			return err
		},
	}
	preview.Flags().StringVar(&project, "project", ".", "Directory within the Git checkout to preview")
	preview.Flags().StringVar(&logPath, "log-path", "", "Runtime JSONL log path (default: resolved from config)")
	preview.Flags().StringVar(&since, "since", "7d", "Start of the reporting window (duration or RFC3339 timestamp)")
	preview.Flags().BoolVar(&userMode, "user", false, "Use the per-user runtime log")
	preview.Flags().BoolVar(&systemMode, "system", false, "Use the system runtime log")
	preview.MarkFlagsMutuallyExclusive("user", "system")
	cmd.AddCommand(preview)
	return cmd
}

func init() { rootCmd.AddCommand(newContextCommand()) }
