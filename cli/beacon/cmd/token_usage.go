package cmd

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/dashboard"
	endpointinventory "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/inventory"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/lifecycle"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/pricing"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/tokens"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

type tokenUsageOptions struct {
	userMode   bool
	systemMode bool
	logPath    string
	jsonOutput bool
	since      string
	until      string
	session    string
	model      string
	harness    string
	repository string
	runID      string
	bucket     string
	top        int
	coverage   bool
	insights   bool
	// pricingFile names an overrides file to price with instead of the default location.
	pricingFile string
}

var tokenUsageOpts tokenUsageOptions

// tokenUsageNow is the time --since and --until durations count back from; tests replace it.
var tokenUsageNow = time.Now

var tokenUsageCmd = &cobra.Command{
	Use:          "token-usage",
	Short:        "Report token usage and attribution from Beacon runtime logs",
	SilenceUsage: true,
	RunE:         runTokenUsage,
}

func runTokenUsage(cmd *cobra.Command, args []string) error {
	userMode := flagsUserMode(tokenUsageOpts.userMode, tokenUsageOpts.systemMode)
	runtimeLog := lifecycle.ResolveRuntimeLog(userMode, tokenUsageOpts.logPath)
	query := dashboard.EventQuery{
		Session:                 tokenUsageOpts.session,
		Model:                   tokenUsageOpts.model,
		Harness:                 tokenUsageOpts.harness,
		Repository:              tokenUsageOpts.repository,
		IncludeTokenCompactions: tokenUsageOpts.insights,
	}
	now := tokenUsageNow()
	var err error
	if query.Since, err = parseTimeFlag("--since", tokenUsageOpts.since, now); err != nil {
		return err
	}
	if query.Until, err = parseTimeFlag("--until", tokenUsageOpts.until, now); err != nil {
		return err
	}
	if tokenUsageOpts.coverage {
		return runTokenCoverage(cmd, runtimeLog.EffectiveLogPath, query)
	}
	// The aggregator applies both bounds itself (tokens.Options.Since/Until): it needs the complete
	// series to difference cumulative counters before dropping out-of-window contributions.
	// Session state is classified over the requested window before the bounds are cleared.
	query, err = dashboard.ResolveSessionState(runtimeLog.EffectiveLogPath, query)
	if err != nil {
		return err
	}
	since := query.Since
	until := query.Until
	query.Since = time.Time{}
	query.Until = time.Time{}
	events, contexts, err := dashboard.ReadTokenEventsAppendOrder(runtimeLog.EffectiveLogPath, query)
	if err != nil {
		return err
	}
	pricer, err := tokenUsagePricer(userMode, tokenUsageOpts.pricingFile)
	if err != nil {
		return err
	}
	opts := tokens.Options{
		SessionID:       tokenUsageOpts.session,
		TopLimit:        tokenUsageOpts.top,
		IncludeInsights: tokenUsageOpts.insights,
		Pricer:          pricer,
		Since:           since,
		Until:           until,
	}
	if bucket := strings.TrimSpace(tokenUsageOpts.bucket); bucket != "" {
		parsed, err := time.ParseDuration(bucket)
		if err != nil || parsed <= 0 {
			return fmt.Errorf("invalid --bucket %q: use a positive duration such as 1h or 15m", bucket)
		}
		opts.BucketSize = parsed
	}
	report := tokens.AggregateScopedWithContexts(events, contexts, tokenUsageOpts.runID, opts)
	out := cmd.OutOrStdout()
	if tokenUsageOpts.jsonOutput {
		encoder := json.NewEncoder(out)
		encoder.SetIndent("", "  ")
		if report.Insights != nil {
			tokens.RenderInsightCoverage(cmd.ErrOrStderr(), report.InsightCoverage)
			return encoder.Encode(*report.Insights)
		}
		return encoder.Encode(report)
	}
	if report.Insights != nil {
		tokens.RenderInsights(out, *report.Insights, report.InsightCoverage)
		return nil
	}
	tokens.RenderText(out, report)
	return nil
}

// tokenUsagePricer loads the overrides file the estimate prices with. The default location may
// hold nothing, which is fine; a file named with --pricing-file must exist. An invalid file is
// an error in both cases, because a report that quietly fell back to list prices would read as
// priced at the rates the file was written to set.
func tokenUsagePricer(userMode bool, explicit string) (*pricing.Pricer, error) {
	if path := strings.TrimSpace(explicit); path != "" {
		return pricing.LoadPricer(pricing.Default(), path, true)
	}
	return pricing.LoadPricer(pricing.Default(), pricing.DefaultOverridesPath(userMode), false)
}

// runTokenCoverage answers "is this total all of it", which the usage report itself cannot: a
// runtime whose telemetry never arrives is indistinguishable from one nobody used, since both are
// simply absent from every rollup.
//
// It deliberately drops the session, model, repository and run filters and keeps only the time
// window and the harness scope. Those filters select usage-bearing events almost by definition --
// an event carries no model unless it carried a model call -- so a coverage report computed over
// them would find every runtime covered and prove nothing. The window is what a reader is
// actually asking about.
func runTokenCoverage(cmd *cobra.Command, logPath string, query dashboard.EventQuery) error {
	// The harness scope is applied here rather than handed to the event reader, so that both
	// halves of the join -- the events and the installed list below -- are filtered on the
	// canonical name by the same code.
	//
	// matchesQuery now normalizes too, so passing the scope through would also work. Keeping it
	// explicit is deliberate: this join is only correct while both sides agree on what a harness
	// name is, and an asymmetry between them is what reported a runtime that had spent tokens as
	// inactive. That should not rest on the filter semantics of a function shared with the
	// dashboard API, which can reasonably change for its own reasons.
	events, _, err := dashboard.ReadTokenEventsAppendOrder(logPath, dashboard.EventQuery{
		Since: query.Since,
		Until: query.Until,
	})
	if err != nil {
		return err
	}
	want := asymptoteobserve.NormalizeHarnessName(strings.TrimSpace(query.Harness))
	if want != "" {
		scopedEvents := events[:0]
		for _, event := range events {
			if strings.EqualFold(asymptoteobserve.NormalizeHarnessName(event.Harness.Name), want) {
				scopedEvents = append(scopedEvents, event)
			}
		}
		events = scopedEvents
	}
	// Installed runtimes come from the config scanner rather than from the log, because the whole
	// question is which configured runtime is missing from the log. tokens.InstalledRuntimes keeps
	// only the rows Beacon itself wired up; the scanner reports files a runtime might read, which
	// is a different and much larger set.
	configs := make([]tokens.InstalledConfig, 0)
	for _, config := range endpointinventory.Scan(endpointinventory.Options{}).Configs {
		configs = append(configs, tokens.InstalledConfig{
			Runtime:       config.Runtime,
			Path:          config.Path,
			Kind:          config.ConfigKind,
			BeaconManaged: config.BeaconManaged,
			Exists:        config.Exists,
		})
	}
	installed := tokens.InstalledRuntimes(configs)
	// A harness scope narrows the events, so it has to narrow the installed list with them.
	// Otherwise every other installed runtime has no events in the filtered set and is reported
	// inactive -- which reads as "installed but unused this window" when the truth is only that
	// the reader asked about a different runtime.
	if want != "" {
		kept := installed[:0]
		for _, name := range installed {
			if strings.EqualFold(asymptoteobserve.NormalizeHarnessName(name), want) {
				kept = append(kept, name)
			}
		}
		installed = kept
	}
	report := tokens.Coverage(events, installed)
	out := cmd.OutOrStdout()
	if tokenUsageOpts.jsonOutput {
		encoder := json.NewEncoder(out)
		encoder.SetIndent("", "  ")
		return encoder.Encode(report)
	}
	tokens.RenderCoverageText(out, report)
	return nil
}

func init() {
	rootCmd.AddCommand(tokenUsageCmd)
	tokenUsageCmd.Flags().BoolVar(&tokenUsageOpts.userMode, "user", true, "Use per-user endpoint paths")
	tokenUsageCmd.Flags().BoolVar(&tokenUsageOpts.systemMode, "system", false, "Use system endpoint paths and the system collector service")
	tokenUsageCmd.Flags().StringVar(&tokenUsageOpts.logPath, "log-path", "", "Runtime JSONL log path (defaults to the local runtime log; in CI point at the session log)")
	tokenUsageCmd.Flags().BoolVar(&tokenUsageOpts.jsonOutput, "json", false, "Print the token usage report as JSON")
	tokenUsageCmd.Flags().StringVar(&tokenUsageOpts.since, "since", "", "Only include events at or after this time: a duration back from now such as 24h or 7d, a date YYYY-MM-DD (local midnight), or RFC3339")
	tokenUsageCmd.Flags().StringVar(&tokenUsageOpts.until, "until", "", "Only include events at or before this time: a duration back from now such as 24h or 7d, a date YYYY-MM-DD (local midnight), or RFC3339")
	tokenUsageCmd.Flags().StringVar(&tokenUsageOpts.session, "session", "", "Filter to one session and include per-step detail")
	tokenUsageCmd.Flags().StringVar(&tokenUsageOpts.model, "model", "", "Filter by model name")
	tokenUsageCmd.Flags().StringVar(&tokenUsageOpts.harness, "harness", "", "Filter by harness name")
	tokenUsageCmd.Flags().StringVar(&tokenUsageOpts.repository, "repository", "", "Filter by repository")
	tokenUsageCmd.Flags().StringVar(&tokenUsageOpts.runID, "run-id", "", "Filter by CI run id")
	tokenUsageCmd.Flags().StringVar(&tokenUsageOpts.bucket, "bucket", "", "Time-series bucket size (for example 1h or 15m)")
	tokenUsageCmd.Flags().IntVar(&tokenUsageOpts.top, "top", 0, "Limit each grouping to the top N entries (0 keeps all)")
	tokenUsageCmd.Flags().StringVar(&tokenUsageOpts.pricingFile, "pricing-file", "", "Pricing overrides file for the cost estimate (defaults to <endpoint>/pricing/overrides.json when present)")
	tokenUsageCmd.Flags().BoolVar(&tokenUsageOpts.coverage, "coverage", false, "Report which runtimes contributed token telemetry instead of the usage totals")
	tokenUsageCmd.Flags().BoolVar(&tokenUsageOpts.insights, "insights", false, "Report cache reuse and context pressure findings instead of usage totals")
	tokenUsageCmd.MarkFlagsMutuallyExclusive("coverage", "insights")
}
