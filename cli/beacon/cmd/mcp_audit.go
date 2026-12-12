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
	var sinceArg, logPath, catalogPath string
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
			if logPath != "" {
				info, err := os.Stat(log.EffectiveLogPath)
				if err != nil {
					return fmt.Errorf("read MCP activity: %w", err)
				}
				if !info.Mode().IsRegular() {
					return fmt.Errorf("--log-path must point to a regular file")
				}
			}
			catalog, err := readMCPAuditCatalog(catalogPath)
			if err != nil {
				return fmt.Errorf("--tool-catalog: %w", err)
			}
			config := inventory.Scan(inventory.Options{WorkingDir: cwd, MCPOnly: true})
			var coverage mcpaudit.Coverage
			for _, file := range config.Configs {
				// Only a file that can define MCP servers withholds unused
				// candidates, and only for its own runtime's servers.
				if file.ParserMode == "metadata_only" || (file.ConfigKind != inventory.KindNativeConfig && file.ConfigKind != inventory.KindManagedConfig) {
					continue
				}
				switch file.ParserStatus {
				case inventory.StatusUnreadable, inventory.StatusParseFailed, inventory.StatusPartial, inventory.StatusUnsupported:
					coverage.ConfigIncomplete(file.Runtime)
				}
			}
			report, err := mcpaudit.ScanWithCoverage(config.MCPServers, cwd, since, now, func(fn func(schema.Event) error) error {
				skipped, err := dashboard.StreamEventsWithDiagnostics(cmd.Context(), log.EffectiveLogPath, fn)
				coverage.SkippedLogRecords += skipped
				return err
			}, mcpaudit.ScanOptions{Unused: unused, Catalog: catalog}, &coverage)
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
	cmd.Flags().BoolVar(&unused, "unused", false, "Show unused server and known tool candidates where MCP telemetry permits")
	cmd.Flags().BoolVar(&jsonOutput, "json", false, "Output JSON")
	cmd.Flags().BoolVar(&user, "user", true, "Use per-user endpoint logs")
	cmd.Flags().BoolVar(&system, "system", false, "Use system endpoint logs")
	cmd.Flags().StringVar(&logPath, "log-path", "", "Runtime JSONL log path")
	cmd.Flags().StringVar(&catalogPath, "tool-catalog", "", "Local JSON catalog of declared MCP tool names")
	return cmd
}

func readMCPAuditCatalog(path string) (mcpaudit.ToolCatalog, error) {
	if path == "" {
		return mcpaudit.ToolCatalog{}, nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return mcpaudit.ToolCatalog{}, err
	}
	if !info.Mode().IsRegular() {
		return mcpaudit.ToolCatalog{}, fmt.Errorf("must point to a regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return mcpaudit.ToolCatalog{}, err
	}
	defer file.Close()
	return mcpaudit.ReadToolCatalog(file)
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
			if stats.Calls == 0 && (stats.UnmatchedEvents > 0 || status == mcpaudit.NoTelemetry || status == mcpaudit.PossiblyUsed || status == mcpaudit.Incomplete) {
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
				writeStats("", "  "+tool.Name, tool.Status, tool.Stats)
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
		fmt.Fprintln(w, "No configured servers or known tools met the unused filter. Missing MCP telemetry, ambiguous activity, or incomplete coverage can hide candidates.")
	} else {
		fmt.Fprintln(w, "No configured MCP servers found in the current scan.")
	}
	if len(report.OutsideConfig) > 0 {
		fmt.Fprintln(w, "\nObserved, not in current config scan:")
		writeRows(report.OutsideConfig)
	}
	if c := report.Coverage; c.SkippedLogRecords > 0 || c.IncompleteConfigs > 0 {
		fmt.Fprintf(w, "\nIncomplete coverage: %d skipped log records, %d config files not fully read. Unused servers are not inferred.\n", c.SkippedLogRecords, c.IncompleteConfigs)
	}
	if report.UnattributedActivity > 0 {
		fmt.Fprintf(w, "\n%d MCP activity records or calls could not be attributed unambiguously.\n", report.UnattributedActivity)
	}
	if report.UnmatchedCatalogServers > 0 {
		fmt.Fprintf(w, "\n%d catalog server entries did not match the current config scan.\n", report.UnmatchedCatalogServers)
	}
	if report.StaleCatalogServers > 0 {
		fmt.Fprintf(w, "\n%d servers called tools missing from their catalog. Unused tools are not inferred for those servers.\n", report.StaleCatalogServers)
	}
	if report.ToolCoverage == "observed_only" {
		fmt.Fprintln(w, "\nNo tool declarations were found in the current scan. Use --tool-catalog to supply known tool names.")
	}
	fmt.Fprintln(w, "For package and security checks, see `beacon packages installed` and `beacon intel`.")
	return w.Flush()
}

func auditCell(value string) string {
	if strings.ContainsFunc(value, func(r rune) bool { return unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) }) {
		return strconv.QuoteToASCII(value)
	}
	return value
}
