package cmd

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
	"unicode"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/dashboard"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/inventory"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/lifecycle"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/mcpaudit"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/spf13/cobra"
)

func init() { mcpCmd.AddCommand(newMCPAuditCmd()) }

func newMCPAuditCmd() *cobra.Command {
	var sinceArg, logPath string
	var unused, jsonOutput, user, system bool
	cmd := &cobra.Command{
		Use: "audit", Short: "Compare configured MCP servers with observed tool usage",
		Args: cobra.NoArgs, SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			now := time.Now().UTC()
			since, err := parseTimeFlag("--since", sinceArg, now)
			if err != nil {
				return err
			}
			if since.After(now) {
				return fmt.Errorf("--since must not be in the future")
			}
			cwd, err := os.Getwd()
			if err != nil {
				return err
			}
			log := lifecycle.ResolveRuntimeLog(flagsUserMode(user, system), logPath)
			config := inventory.Scan(inventory.Options{WorkingDir: cwd})
			report, err := mcpaudit.Scan(config.MCPServers, cwd, since, now, func(fn func(schema.Event) error) error {
				return dashboard.StreamEvents(log.EffectiveLogPath, fn)
			}, unused)
			if err != nil {
				return fmt.Errorf("read MCP activity: %w", err)
			}
			if log.Warning != "" {
				fmt.Fprintln(cmd.ErrOrStderr(), log.Warning)
			}
			if jsonOutput {
				encoder := json.NewEncoder(cmd.OutOrStdout())
				encoder.SetIndent("", "  ")
				return encoder.Encode(report)
			}
			return writeMCPAudit(cmd.OutOrStdout(), report, unused)
		},
	}
	cmd.Flags().StringVar(&sinceArg, "since", "30d", "Start of the usage window (e.g. 7d, 24h, or a date)")
	cmd.Flags().BoolVar(&unused, "unused", false, "Show configured servers with no observed calls where the agent has telemetry")
	cmd.Flags().BoolVar(&jsonOutput, "json", false, "Output JSON")
	cmd.Flags().BoolVar(&user, "user", true, "Use per-user endpoint logs")
	cmd.Flags().BoolVar(&system, "system", false, "Use system endpoint logs")
	cmd.Flags().StringVar(&logPath, "log-path", "", "Runtime JSONL log path")
	return cmd
}

func writeMCPAudit(out io.Writer, report mcpaudit.Report, unused bool) error {
	w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "Config: current user and project. Usage: local log across projects.")
	if !report.Since.IsZero() {
		fmt.Fprintf(w, "Since: %s\n", report.Since.Format(time.RFC3339))
	}
	writeRows := func(rows []mcpaudit.Server) {
		fmt.Fprintln(w, "Agent\tServer / Tool\tCalls\tFailed (known)\tp50\tp95\tLast used\tStatus")
		writeStats := func(agent, name, status string, stats mcpaudit.Stats) {
			calls, failed, p50, p95, last := strconv.Itoa(stats.Calls), "—", "—", "—", "—"
			if stats.Calls == 0 && (stats.UnmatchedEvents > 0 || status == mcpaudit.NoTelemetry || status == mcpaudit.PossiblyUsed) {
				calls = "—"
			}
			if stats.FailureRate != nil {
				failed = fmt.Sprintf("%d/%d (%.0f%%)", stats.Failures, stats.KnownOutcomes, *stats.FailureRate*100)
			}
			if stats.P50MS != nil {
				p50 = fmt.Sprintf("%dms", *stats.P50MS)
			}
			if stats.P95MS != nil {
				p95 = fmt.Sprintf("%dms (n=%d)", *stats.P95MS, stats.DurationSamples)
			}
			if stats.LastUsed != nil {
				last = stats.LastUsed.Format(time.RFC3339)
			}
			if stats.UnmatchedEvents > 0 {
				status += fmt.Sprintf(" [%d unmatched]", stats.UnmatchedEvents)
			}
			if stats.ConflictingOutcomes > 0 {
				status += fmt.Sprintf(" [%d conflicting outcomes]", stats.ConflictingOutcomes)
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", auditCell(agent), auditCell(name), calls, failed, p50, p95, last, status)
		}
		for _, row := range rows {
			writeStats(row.Agent, row.Name, row.Status, row.Stats)
			for _, tool := range row.Tools {
				writeStats("", "  "+tool.Name, "", tool.Stats)
			}
			if row.Status == mcpaudit.NoCalls {
				for _, loc := range row.Locations {
					if loc.Key == "" {
						fmt.Fprintf(w, "  Config: %s\n", auditCell(loc.File))
						continue
					}
					fmt.Fprintf(w, "  Config: %s (key %s)\n", auditCell(loc.File), auditCell(loc.Key))
				}
			}
		}
	}
	if len(report.Servers) > 0 {
		writeRows(report.Servers)
	} else if unused {
		fmt.Fprintln(w, "No configured servers met the unused filter. Servers with no telemetry or ambiguous activity are excluded.")
	} else {
		fmt.Fprintln(w, "No configured MCP servers found in the current scan.")
	}
	if len(report.OutsideConfig) > 0 {
		fmt.Fprintln(w, "\nObserved, not in current config scan:")
		writeRows(report.OutsideConfig)
	}
	if report.UnattributedActivity > 0 {
		fmt.Fprintf(w, "\n%d MCP activity records or calls could not be attributed unambiguously.\n", report.UnattributedActivity)
	}
	fmt.Fprintln(w, "\nFor package and security checks, see `beacon packages installed` and `beacon intel`.")
	return w.Flush()
}

func auditCell(value string) string {
	if strings.ContainsFunc(value, unicode.IsControl) {
		return strconv.Quote(value)
	}
	return value
}
