package cmd

import (
	"encoding/json"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/dashboard"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/lifecycle"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/learning"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/stats"
)

type memoryProfileOptions struct {
	userMode   bool
	systemMode bool
	logPath    string
	project    string
	since      string
	jsonOutput bool
}

var memoryProfileOpts = memoryProfileOptions{userMode: true}

var memoryProfileCmd = &cobra.Command{
	Use:          "profile",
	Short:        "Derive commands and changed paths that work in this project",
	Args:         cobra.NoArgs,
	SilenceUsage: true,
	RunE:         runMemoryProfile,
}

func runMemoryProfile(cmd *cobra.Command, _ []string) error {
	since, err := parseMemoryTime("since", memoryProfileOpts.since)
	if err != nil {
		return err
	}
	project, err := learning.ResolveProject(memoryProfileOpts.project)
	if err != nil {
		return fmt.Errorf("resolve project: %w", err)
	}
	userMode := flagsUserMode(memoryProfileOpts.userMode, memoryProfileOpts.systemMode)
	runtimeLog := lifecycle.ResolveRuntimeLog(userMode, memoryProfileOpts.logPath)
	if runtimeLog.Warning != "" {
		fmt.Fprintf(cmd.ErrOrStderr(), "warning: %s\n", runtimeLog.Warning)
	}
	events := []schema.Event{}
	if err := dashboard.StreamReports(runtimeLog.EffectiveLogPath, func(event schema.Event) error {
		events = append(events, event)
		return nil
	}); err != nil {
		return fmt.Errorf("read Beacon runtime log %s: %w", runtimeLog.EffectiveLogPath, err)
	}
	report := stats.Profile(events, stats.ProfileOptions{
		Repository: project.Path, Since: since,
	})
	if memoryProfileOpts.jsonOutput {
		encoder := json.NewEncoder(cmd.OutOrStdout())
		encoder.SetIndent("", "  ")
		return encoder.Encode(report)
	}
	stats.RenderProfileText(cmd.OutOrStdout(), report)
	return nil
}

func init() {
	memoryCmd.AddCommand(memoryProfileCmd)
	memoryProfileCmd.Flags().BoolVar(&memoryProfileOpts.userMode, "user", true, "Use per-user endpoint paths")
	memoryProfileCmd.Flags().BoolVar(&memoryProfileOpts.systemMode, "system", false, "Use system endpoint paths")
	memoryProfileCmd.Flags().StringVar(&memoryProfileOpts.logPath, "log-path", "", "Runtime JSONL log path (defaults to the local runtime log)")
	memoryProfileCmd.Flags().StringVar(&memoryProfileOpts.project, "project", "", "Project path (defaults to the current git repository root)")
	memoryProfileCmd.Flags().StringVar(&memoryProfileOpts.since, "since", "", "Only use events at or after this RFC3339 time")
	memoryProfileCmd.Flags().BoolVar(&memoryProfileOpts.jsonOutput, "json", false, "Print the stable "+stats.ProfileSchemaVersion+" JSON schema")
}
