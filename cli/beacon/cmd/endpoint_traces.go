package cmd

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/dashboard"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/lifecycle"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/traceview"
)

var endpointTraceOpts struct {
	query       string
	harness     string
	repository  string
	since       string
	until       string
	limit       int
	page        int
	state       string
	visibility  string
	resultLevel string
	offset      int
	aroundEvent int
	before      int
	after       int
	eventTypes  string
}

var endpointTracesCmd = &cobra.Command{
	Use:   "traces",
	Short: "Search local endpoint traces and keep their history",
}

var topLevelTracesCmd = &cobra.Command{
	Use:          "traces",
	Short:        "Browse local endpoint traces in the terminal",
	SilenceUsage: true,
	RunE:         runTopLevelTraces,
}

var runTraceView = traceview.Run

func runTopLevelTraces(cmd *cobra.Command, args []string) error {
	logPath := endpointTraceLogPath()
	offerTraceHistory(logPath, true)
	if !isTerminal(os.Stdin) || !isTerminal(os.Stdout) || strings.EqualFold(os.Getenv("TERM"), "dumb") {
		result, err := dashboard.ReadTraceList(logPath, dashboard.TraceQuery{Limit: 100})
		if err != nil {
			return err
		}
		printPlainTraceList(cmd.OutOrStdout(), result)
		return nil
	}
	return runTraceView(logPath, os.Stdin, cmd.OutOrStdout())
}

func printPlainTraceList(out io.Writer, result dashboard.TraceListResultV1) {
	for _, trace := range result.Traces {
		title := strings.Join(strings.Fields(trace.Title), " ")
		fmt.Fprintf(out, "%s\t%s\t%s\t%s%s\n", trace.ID, trace.Harness.Name, trace.UpdatedAt, title, plainSharing(trace))
	}
	if result.Truncated {
		fmt.Fprintf(out, "Showing %d of %d traces; use `beacon endpoint traces list --page` to continue.\n", result.Returned, result.TotalMatched)
	}
}

// plainSharing is a shared trace's extra column: its state and link, and for a stale trace the
// command that refreshes it.
func plainSharing(trace dashboard.TraceSummaryV1) string {
	if trace.Sharing.URL == "" {
		return ""
	}
	column := "\t" + trace.Sharing.State + " " + trace.Sharing.URL
	if trace.Sharing.State == "stale" && trace.Sharing.RefreshCommand != "" {
		column += " (" + trace.Sharing.RefreshCommand + ")"
	}
	return column
}

var endpointTracesStatusCmd = &cobra.Command{
	Use:          "status",
	Short:        "Show the local trace history's status",
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		logPath := endpointTraceLogPath()
		offerTraceHistory(logPath, false)
		status, err := dashboard.TraceStoreStatus(logPath)
		if err != nil {
			return err
		}
		if endpointOpts.jsonOutput {
			return json.NewEncoder(cmd.OutOrStdout()).Encode(status)
		}
		printTraceStoreStatus(cmd.OutOrStdout(), logPath, status)
		return nil
	},
}

var endpointTracesReindexCmd = &cobra.Command{
	Use:   "reindex",
	Short: "Create or update the local trace history from the runtime log",
	Long: `Create or update the local trace history (history.db) from the runtime log.

The runtime log rotates after about 60MB, a day or two of agent activity. The local history keeps
sessions after that, for --retention-days or until it reaches --max-size-mb, whichever comes
first, and makes trace search faster. Every trace command keeps it up to date once it exists.`,
	SilenceUsage: true,
	RunE:         runEndpointTracesReindex,
}

var endpointTracesListCmd = &cobra.Command{
	Use:          "list",
	Short:        "List local traces",
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		logPath := endpointTraceLogPath()
		query, err := endpointTraceFilteredQuery()
		if err != nil {
			return err
		}
		warnFilteredTraceHistory(cmd, query)
		offerTraceHistory(logPath, true)
		result, err := dashboard.ReadTraceList(logPath, query)
		if err != nil {
			return err
		}
		if endpointOpts.jsonOutput {
			return json.NewEncoder(cmd.OutOrStdout()).Encode(result)
		}
		printPlainTraceList(cmd.OutOrStdout(), result)
		return nil
	},
}

var endpointTracesSearchCmd = &cobra.Command{
	Use:          "search <pattern>",
	Short:        "Search local trace metadata and indexed event text",
	Args:         cobra.ExactArgs(1),
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		query, err := endpointTraceFilteredQuery()
		if err != nil {
			return err
		}
		query.Q = args[0]
		query.ResultLevel = endpointTraceOpts.resultLevel
		logPath := endpointTraceLogPath()
		warnFilteredTraceHistory(cmd, query)
		offerTraceHistory(logPath, true)
		result, err := dashboard.SearchTraces(logPath, query)
		if err != nil {
			return err
		}
		out := cmd.OutOrStdout()
		if endpointOpts.jsonOutput {
			return json.NewEncoder(out).Encode(result)
		}
		if result.ResultLevel == "event" {
			for _, match := range result.Events {
				fmt.Fprintf(out, "%s\t#%d\t%s\t%s\n", match.Trace.ID, match.Event.Number, match.Event.Type, strings.Join(strings.Fields(traceFirstNonEmpty(match.Snippet, match.Event.Title, match.Event.Summary)), " "))
			}
		} else {
			for _, trace := range result.Traces {
				fmt.Fprintf(out, "%s\t%s\t%s\n", trace.ID, trace.Harness.Name, strings.Join(strings.Fields(trace.Title), " "))
			}
		}
		return nil
	},
}

var endpointTracesShowCmd = &cobra.Command{
	Use:          "show <trace-id>",
	Short:        "Show events from one local trace",
	Args:         cobra.ExactArgs(1),
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		logPath := endpointTraceLogPath()
		offerTraceHistory(logPath, true)
		query := endpointTraceQuery()
		query.BeforeSet = cmd.Flags().Changed("before")
		query.AfterSet = cmd.Flags().Changed("after")
		result, ok, err := dashboard.ShowTrace(logPath, args[0], query)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("trace not found: %s", args[0])
		}
		out := cmd.OutOrStdout()
		if endpointOpts.jsonOutput {
			return json.NewEncoder(out).Encode(result)
		}
		fmt.Fprintf(out, "%s\t%s\n", result.Trace.ID, strings.Join(strings.Fields(result.Trace.Title), " "))
		for _, event := range result.Events {
			fmt.Fprintf(out, "#%d\t%s\t%s\n", event.Number, event.Type, strings.Join(strings.Fields(traceFirstNonEmpty(event.Title, event.Summary)), " "))
			if event.Content != nil && event.Content.Text != "" {
				fmt.Fprintln(out, indentTraceText(event.Content.Text))
			}
			if event.Command != nil && event.Command.Command != "" {
				fmt.Fprintln(out, indentTraceText(event.Command.Command))
			}
		}
		if result.Range.ReturnedEvents < result.Range.TotalEvents {
			fmt.Fprintf(out, "Showing %d of %d events from offset %d.\n", result.Range.ReturnedEvents, result.Range.TotalEvents, result.Range.Offset)
		}
		return nil
	},
}

func endpointTraceLogPath() string {
	runtimeLog := lifecycle.ResolveRuntimeLog(endpointUserMode(), endpointOpts.logPath)
	return runtimeLog.EffectiveLogPath
}

func warnFilteredTraceHistory(cmd *cobra.Command, query dashboard.TraceQuery) {
	if !dashboard.HistoryStoreEnabled() {
		return
	}
	if query.Harness == "" && query.Repository == "" && query.Since.IsZero() && query.Until.IsZero() {
		return
	}
	fmt.Fprintln(cmd.ErrOrStderr(), "Beacon: these filters read the runtime log only; results exclude traces kept only in local history.")
}

func endpointTraceFilteredQuery() (dashboard.TraceQuery, error) {
	query := endpointTraceQuery()
	query.Harness = endpointTraceOpts.harness
	query.Repository = endpointTraceOpts.repository
	var err error
	if query.Since, err = parseMemoryTime("since", endpointTraceOpts.since); err != nil {
		return dashboard.TraceQuery{}, err
	}
	if query.Until, err = parseMemoryTime("until", endpointTraceOpts.until); err != nil {
		return dashboard.TraceQuery{}, err
	}
	if !query.Since.IsZero() && !query.Until.IsZero() && query.Since.After(query.Until) {
		return dashboard.TraceQuery{}, fmt.Errorf("since must be at or before until")
	}
	return query, nil
}

func endpointTraceQuery() dashboard.TraceQuery {
	return dashboard.TraceQuery{
		EventQuery:  dashboard.EventQuery{Q: endpointTraceOpts.query},
		Limit:       endpointTraceOpts.limit,
		Page:        endpointTraceOpts.page,
		State:       endpointTraceOpts.state,
		Visibility:  endpointTraceOpts.visibility,
		ResultLevel: endpointTraceOpts.resultLevel,
		Offset:      endpointTraceOpts.offset,
		AroundEvent: endpointTraceOpts.aroundEvent,
		Before:      endpointTraceOpts.before,
		After:       endpointTraceOpts.after,
		EventTypes:  splitCSV(endpointTraceOpts.eventTypes),
	}
}

func indentTraceText(text string) string {
	lines := strings.Split(strings.TrimSpace(text), "\n")
	for i, line := range lines {
		lines[i] = "  " + line
	}
	return strings.Join(lines, "\n")
}

func traceFirstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}
