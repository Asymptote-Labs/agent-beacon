package cmd

import (
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/dashboard"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/lifecycle"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/stats"
)

type statsOptions struct {
	userMode   bool
	systemMode bool
	logPath    string
	week       bool
	day        bool
	since      string
	jsonOutput bool
	markdown   bool
}

var statsOpts statsOptions
var statsNow = time.Now

var statsCmd = &cobra.Command{
	Use:          "stats",
	Short:        "Summarize agent activity, spend, and reliability",
	SilenceUsage: true,
	RunE:         runStats,
}

func runStats(cmd *cobra.Command, args []string) error {
	selectors := 0
	if statsOpts.week {
		selectors++
	}
	if statsOpts.day {
		selectors++
	}
	if strings.TrimSpace(statsOpts.since) != "" {
		selectors++
	}
	if selectors > 1 {
		return fmt.Errorf("use only one of --week, --day, or --since")
	}
	if statsOpts.jsonOutput && statsOpts.markdown {
		return fmt.Errorf("use only one of --json or --markdown")
	}

	now := statsNow()
	var period, previous stats.Period
	switch {
	case statsOpts.day:
		period, previous = stats.CalendarDay(now)
	case strings.TrimSpace(statsOpts.since) != "":
		duration, err := parseStatsDuration(statsOpts.since)
		if err != nil {
			return err
		}
		period, previous = stats.Rolling(now, duration)
	default:
		period, previous = stats.CalendarWeek(now)
	}

	userMode := flagsUserMode(statsOpts.userMode, statsOpts.systemMode)
	runtimeLog := lifecycle.ResolveRuntimeLog(userMode, statsOpts.logPath)
	if runtimeLog.Warning != "" {
		fmt.Fprintf(cmd.ErrOrStderr(), "warning: %s\n", runtimeLog.Warning)
	}
	events, contexts, err := dashboard.ReadTokenEventsAppendOrder(runtimeLog.EffectiveLogPath, dashboard.EventQuery{NoLimit: true})
	if err != nil {
		return fmt.Errorf("read Beacon runtime log %s: %w", runtimeLog.EffectiveLogPath, err)
	}
	pricer, err := tokenUsagePricer(userMode, "")
	if err != nil {
		return err
	}
	report := stats.Aggregate(events, stats.Options{
		Period: period, PreviousPeriod: previous, GeneratedAt: now, Pricer: pricer, TokenContexts: contexts,
	})
	if statsOpts.jsonOutput {
		encoder := json.NewEncoder(cmd.OutOrStdout())
		encoder.SetIndent("", "  ")
		return encoder.Encode(report)
	}
	if statsOpts.markdown {
		stats.RenderMarkdown(cmd.OutOrStdout(), report)
		return nil
	}
	stats.RenderText(cmd.OutOrStdout(), report)
	return nil
}

func parseStatsDuration(value string) (time.Duration, error) {
	value = strings.TrimSpace(value)
	if duration, err := time.ParseDuration(value); err == nil && duration > 0 && duration <= time.Duration(math.MaxInt64/2) {
		return duration, nil
	}
	if strings.HasSuffix(value, "d") {
		days, err := strconv.ParseInt(strings.TrimSuffix(value, "d"), 10, 64)
		if err == nil && days > 0 && days <= int64(math.MaxInt64/2)/int64(24*time.Hour) {
			return time.Duration(days) * 24 * time.Hour, nil
		}
	}
	return 0, fmt.Errorf("invalid --since %q: use a positive duration such as 24h or 7d", value)
}

func init() {
	rootCmd.AddCommand(statsCmd)
	statsCmd.Flags().BoolVar(&statsOpts.userMode, "user", true, "Use per-user endpoint paths")
	statsCmd.Flags().BoolVar(&statsOpts.systemMode, "system", false, "Use system endpoint paths and the system collector service")
	statsCmd.Flags().StringVar(&statsOpts.logPath, "log-path", "", "Runtime JSONL log path (defaults to the local runtime log)")
	statsCmd.Flags().BoolVar(&statsOpts.week, "week", false, "Summarize the current local calendar week (the default)")
	statsCmd.Flags().BoolVar(&statsOpts.day, "day", false, "Summarize the current local calendar day")
	statsCmd.Flags().StringVar(&statsOpts.since, "since", "", "Summarize a rolling duration such as 24h or 7d")
	statsCmd.Flags().BoolVar(&statsOpts.jsonOutput, "json", false, "Print the stable beacon.stats/v1 JSON schema")
	statsCmd.Flags().BoolVar(&statsOpts.markdown, "markdown", false, "Print the report as Markdown")
}
