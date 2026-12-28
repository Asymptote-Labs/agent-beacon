package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/dashboard"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/lifecycle"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/gitlink"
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
var statsOpenRepo = gitlink.OpenRepo

type statsCompareOptions struct {
	repository string
	since      string
	jsonOutput bool
	markdown   bool
	userMode   bool
	systemMode bool
	logPath    string
}

var statsCompareOpts statsCompareOptions

var statsCmd = &cobra.Command{
	Use:          "stats",
	Short:        "Summarize agent activity, spend, and reliability",
	SilenceUsage: true,
	RunE:         runStats,
}

var statsCompareCmd = &cobra.Command{
	Use:          "compare",
	Short:        "Compare coding agents side by side on one repository",
	SilenceUsage: true,
	RunE:         runStatsCompare,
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

func runStatsCompare(cmd *cobra.Command, args []string) error {
	if statsCompareOpts.jsonOutput && statsCompareOpts.markdown {
		return fmt.Errorf("use only one of --json or --markdown")
	}
	duration, err := parseStatsDuration(statsCompareOpts.since)
	if err != nil {
		return err
	}
	repository, err := resolveStatsRepository(cmd.Context(), statsCompareOpts.repository)
	if err != nil {
		return err
	}

	userMode := flagsUserMode(statsCompareOpts.userMode, statsCompareOpts.systemMode)
	runtimeLog := lifecycle.ResolveRuntimeLog(userMode, statsCompareOpts.logPath)
	if runtimeLog.Warning != "" {
		fmt.Fprintf(cmd.ErrOrStderr(), "warning: %s\n", runtimeLog.Warning)
	}
	// Read the runtime log exactly once. Compare passes the returned context slice through to the
	// token aggregator so cumulative counters can still be differenced across the window edge.
	events, contexts, err := dashboard.ReadTokenEventsAppendOrder(runtimeLog.EffectiveLogPath, dashboard.EventQuery{NoLimit: true})
	if err != nil {
		return fmt.Errorf("read Beacon runtime log %s: %w", runtimeLog.EffectiveLogPath, err)
	}
	pricer, err := tokenUsagePricer(userMode, "")
	if err != nil {
		return err
	}
	now := statsNow()
	period, _ := stats.Rolling(now, duration)
	report := stats.Compare(events, stats.CompareOptions{Repository: repository, Period: period, GeneratedAt: now, Pricer: pricer, TokenContexts: contexts, TestCommands: statsTestCommands(cmd.Context(), repository)})
	if statsCompareOpts.jsonOutput {
		encoder := json.NewEncoder(cmd.OutOrStdout())
		encoder.SetIndent("", "  ")
		return encoder.Encode(report)
	}
	if statsCompareOpts.markdown {
		stats.RenderCompareMarkdown(cmd.OutOrStdout(), report)
		return nil
	}
	stats.RenderCompareText(cmd.OutOrStdout(), report)
	return nil
}

// statsTestCommands reads the clone-local beacon.testCommands globs that beacon git verify uses.
// A repository path outside Git has none.
func statsTestCommands(parent context.Context, repository string) []string {
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	values, _ := gitlink.Git{Dir: repository}.Run(ctx, nil, "config", "--local", "--get-all", "beacon.testCommands")
	return gitlink.ParseTestCommandGlobs(strings.Split(values, "\n"))
}

func resolveStatsRepository(parent context.Context, value string) (string, error) {
	if parent == nil {
		parent = context.Background()
	}
	value = strings.TrimSpace(value)
	explicit := value != ""
	if !explicit {
		cwd, err := os.Getwd()
		if err != nil {
			return "", fmt.Errorf("get current directory: %w", err)
		}
		value = cwd
	}
	abs, err := filepath.Abs(value)
	if err != nil {
		return "", fmt.Errorf("resolve repository path %q: %w", value, err)
	}
	abs = filepath.Clean(abs)
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		abs = filepath.Clean(resolved)
	}
	if _, err := os.Stat(abs); err != nil {
		if os.IsNotExist(err) {
			return "", fmt.Errorf("repository path %q does not exist", abs)
		}
		return "", fmt.Errorf("inspect repository path %q: %w", abs, err)
	}
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	repo, err := statsOpenRepo(ctx, gitlink.Git{Dir: abs, ExtraEnv: []string{"LC_ALL=C"}})
	if err == nil {
		root := filepath.Clean(repo.Root)
		if resolved, resolveErr := filepath.EvalSymlinks(root); resolveErr == nil {
			root = filepath.Clean(resolved)
		}
		return root, nil
	}
	if explicit {
		return abs, nil
	}
	if errors.Is(err, gitlink.ErrNotRepository) {
		return "", fmt.Errorf("find current git root: %w", gitlink.ErrNotRepository)
	}
	return "", fmt.Errorf("find git root for %q: %w", abs, err)
}

func init() {
	rootCmd.AddCommand(statsCmd)
	statsCmd.AddCommand(statsCompareCmd)
	statsCmd.Flags().BoolVar(&statsOpts.userMode, "user", true, "Use per-user endpoint paths")
	statsCmd.Flags().BoolVar(&statsOpts.systemMode, "system", false, "Use system endpoint paths and the system collector service")
	statsCmd.Flags().StringVar(&statsOpts.logPath, "log-path", "", "Runtime JSONL log path (defaults to the local runtime log)")
	statsCmd.Flags().BoolVar(&statsOpts.week, "week", false, "Summarize the current local calendar week (the default)")
	statsCmd.Flags().BoolVar(&statsOpts.day, "day", false, "Summarize the current local calendar day")
	statsCmd.Flags().StringVar(&statsOpts.since, "since", "", "Summarize a rolling duration such as 24h or 7d")
	statsCmd.Flags().BoolVar(&statsOpts.jsonOutput, "json", false, "Print the stable beacon.stats/v1 JSON schema")
	statsCmd.Flags().BoolVar(&statsOpts.markdown, "markdown", false, "Print the report as Markdown")
	statsCompareCmd.Flags().StringVar(&statsCompareOpts.repository, "repo", "", "Repository path (defaults to the current git root)")
	statsCompareCmd.Flags().StringVar(&statsCompareOpts.since, "since", "30d", "Compare a rolling duration such as 24h or 30d")
	statsCompareCmd.Flags().BoolVar(&statsCompareOpts.jsonOutput, "json", false, "Print the stable beacon.stats.compare/v1 JSON schema")
	statsCompareCmd.Flags().BoolVar(&statsCompareOpts.markdown, "markdown", false, "Print the comparison as Markdown")
	statsCompareCmd.Flags().BoolVar(&statsCompareOpts.userMode, "user", true, "Use per-user endpoint paths")
	statsCompareCmd.Flags().BoolVar(&statsCompareOpts.systemMode, "system", false, "Use system endpoint paths and the system collector service")
	statsCompareCmd.Flags().StringVar(&statsCompareOpts.logPath, "log-path", "", "Runtime JSONL log path (defaults to the local runtime log)")
}
