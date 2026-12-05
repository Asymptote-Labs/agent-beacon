package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/agentreport"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/agentskills"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/dashboard"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/detect"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/inventory"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/lifecycle"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/intel"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/launchpkg"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/telemetry"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/tokens"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/intelapi"
)

// reportDefaultDays matches the session backfill's window, so the report connect prints covers
// exactly the history the backfill just read.
const reportDefaultDays = int(endpointBackfillWindow / (24 * time.Hour))

var reportOpts struct {
	userMode    bool
	systemMode  bool
	logPath     string
	rulesDir    string
	pricingFile string
	days        int
	jsonOutput  bool
	intel       bool
	top         int
}

var reportCmd = &cobra.Command{
	Use:   "report",
	Short: "Summarize what your AI agents did: agents, models, spend, MCP servers, skills and findings",
	Long: `Summarizes the local Beacon runtime log over the last --days days (30 by default, the window
the install and connect session backfill reads). It covers which agents and models ran, their
estimated spend, the MCP servers they called, the skills they were offered, the credential stores
they read, risky commands, and the top findings of the active threat rules.

It is read-only and offline: the same reading 'beacon scan' and 'beacon token-usage' do. The
report names credential stores, rules and servers, never file paths or command lines, so it is
safe to paste into a ticket.

--intel also checks the MCP servers and skills configured on this machine against Beacon Intel
(https://intel.beacon.sh). That is the one request this command can make, and it sends only what
'beacon intel' and the intel_check_installed tool send by default: public npm and PyPI packages
named in launch commands, and the keys of skills installed from GitHub. It sends no account, token
or telemetry.`,
	Args:         cobra.NoArgs,
	SilenceUsage: true,
	RunE:         runReport,
}

func runReport(cmd *cobra.Command, args []string) error {
	if reportOpts.days <= 0 {
		return fmt.Errorf("--days must be at least 1, got %d", reportOpts.days)
	}
	userMode := flagsUserMode(reportOpts.userMode, reportOpts.systemMode)
	runtimeLog := lifecycle.ResolveRuntimeLog(userMode, reportOpts.logPath)
	until := time.Now()
	in := agentReportRequest{
		UserMode:    userMode,
		LogPath:     runtimeLog.EffectiveLogPath,
		RulesDir:    reportOpts.rulesDir,
		PricingFile: reportOpts.pricingFile,
		Since:       until.Add(-time.Duration(reportOpts.days) * 24 * time.Hour),
		Until:       until,
		Warn:        cmd.ErrOrStderr(),
	}
	if reportOpts.intel {
		in.Intel = func() (map[string]agentreport.IntelVerdict, error) {
			return reportIntelVerdicts(cmd.Context(), cmd.ErrOrStderr())
		}
	}
	report, err := buildAgentReport(in)
	if err != nil {
		return err
	}
	agentReportTelemetry(telemetry.ReportSourceCommand, report, true, 0)
	out := cmd.OutOrStdout()
	if reportOpts.jsonOutput {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(report)
	}
	agentreport.RenderText(out, report, agentreport.RenderOptions{Limit: reportOpts.top})
	return nil
}

// agentReportRequest is what buildAgentReport needs. Intel is nil unless the person asked for
// Beacon Intel verdicts: it is the only part of the report that reaches the network.
type agentReportRequest struct {
	UserMode     bool
	LogPath      string
	RulesDir     string
	PricingFile  string
	Since, Until time.Time
	Intel        func() (map[string]agentreport.IntelVerdict, error)
	// Warn gets the scan's warnings about rules it set aside or could not evaluate. Nil drops
	// them: connect's brief report has no room for them, and `beacon scan` names them.
	Warn io.Writer
}

// buildAgentReport reads the runtime log once for the rules, and once more for token usage over
// the window, and summarizes both. A report with no rules to run still reports the rest.
func buildAgentReport(in agentReportRequest) (agentreport.Report, error) {
	var events []asymptoteobserve.Event
	read := func() ([]asymptoteobserve.Event, error) {
		var err error
		events, err = dashboard.ReadScanEvents(in.LogPath, "")
		return events, err
	}
	scan, err := detect.Scan(in.UserMode, in.RulesDir, read)
	var noRules *detect.NoRulesError
	switch {
	case errors.As(err, &noRules):
		// Without rules there are no findings and no catalog, but the rest is still worth showing.
		if events, err = dashboard.ReadScanEvents(in.LogPath, ""); err != nil {
			return agentreport.Report{}, err
		}
	case err != nil:
		return agentreport.Report{}, err
	}
	if in.Warn != nil {
		detect.WarnSkipped(in.Warn, scan.Skipped, scan.Invalid)
		if n := len(scan.Failed); n > 0 {
			fmt.Fprintf(in.Warn, "warning: %d rule(s) could not be evaluated on every event; run `beacon scan` for details\n", n)
		}
	}

	tokenEvents, contexts, err := dashboard.ReadTokenEventsAppendOrder(in.LogPath, dashboard.EventQuery{Since: in.Since, Until: in.Until})
	if err != nil {
		return agentreport.Report{}, err
	}
	pricer, err := tokenUsagePricer(in.UserMode, in.PricingFile)
	if err != nil {
		return agentreport.Report{}, err
	}
	usage := tokens.AggregateScopedWithContexts(tokenEvents, contexts, "", tokens.Options{Pricer: pricer})

	inputs := agentreport.Inputs{
		Since:      in.Since,
		Until:      in.Until,
		Tokens:     &usage,
		Findings:   scan.Findings,
		Categories: agentreport.RuleCategories(scan.Rules),
		Now:        in.Until,
	}
	for _, rule := range scan.Rules {
		for _, catalog := range rule.Rule().Definitions().Catalogs() {
			if !slices.Contains(inputs.Catalogs, catalog) {
				inputs.Catalogs = append(inputs.Catalogs, catalog)
			}
		}
	}
	if in.Intel != nil {
		verdicts, err := in.Intel()
		if err != nil {
			return agentreport.Report{}, fmt.Errorf("Beacon Intel: %w", err)
		}
		if verdicts == nil {
			verdicts = map[string]agentreport.IntelVerdict{}
		}
		inputs.Intel = verdicts
	}
	return agentreport.Build(events, inputs), nil
}

// reportIntelVerdicts checks this machine's configured MCP servers and skills against Beacon
// Intel, sending exactly what intel_check_installed sends by default (no private names).
func reportIntelVerdicts(ctx context.Context, warn io.Writer) (map[string]agentreport.IntelVerdict, error) {
	if intel.Disabled() {
		return nil, errors.New("turned off by BEACON_INTEL=0")
	}
	env := launchpkg.CurrentRegistryEnv()
	inv := inventory.Scan(inventory.Options{SkipProjectScope: true, LauncherEnv: &env})
	items, _ := intel.FromInventory(inv, intel.FromInventoryOptions{BeaconSkill: beaconInstalledSkill(agentskills.Names())})
	if len(items) == 0 {
		return map[string]agentreport.IntelVerdict{}, nil
	}
	client, err := newIntelClient()
	if err != nil {
		return nil, err
	}
	var outcomes []intelapi.CheckOutcome
	for start := 0; start < len(items); start += intelapi.MaxCheck {
		end := min(start+intelapi.MaxCheck, len(items))
		batch := make([]intelapi.CheckItem, 0, end-start)
		for _, item := range items[start:end] {
			batch = append(batch, intelapi.CheckItem{Q: item.Q, Kind: item.Kind})
		}
		res, _, err := client.Check(ctx, batch)
		if err != nil {
			return nil, err
		}
		if len(res.Results) != len(batch) {
			return nil, fmt.Errorf("answered %d results for %d artifacts", len(res.Results), len(batch))
		}
		outcomes = append(outcomes, res.Results...)
	}
	if warn != nil {
		fmt.Fprintf(warn, "Checked %d MCP server(s) and skill(s) against Beacon Intel.\n", len(items))
	}
	return intelVerdictsByName(items, outcomes), nil
}

// beaconInstalledSkill reports whether an inventoried skill is one Beacon installed itself, the way
// the MCP server's intel_check_installed tells, so Beacon never checks its own skills.
func beaconInstalledSkill(names []string) func(inventory.Skill) bool {
	known := map[string]bool{}
	for _, name := range names {
		known[name] = true
	}
	return func(s inventory.Skill) bool {
		return known[strings.TrimSpace(s.SkillName)] && s.SourceScope == inventory.ScopeUser && s.ManifestPath != "" && agentskills.Managed(filepath.Dir(s.ManifestPath))
	}
}

// intelVerdictsByName turns Intel's outcomes, parallel to items, into verdicts keyed by the name
// each server or skill is configured under, which is the name agents call it by in the log. A
// verdict is the matched artifact's risk, or the status when nothing matched ("not_found" means
// never checked, not safe). Where one name was looked up more than once, the riskier verdict wins.
func intelVerdictsByName(items []intel.Installed, outcomes []intelapi.CheckOutcome) map[string]agentreport.IntelVerdict {
	out := map[string]agentreport.IntelVerdict{}
	for i, item := range items {
		if i >= len(outcomes) {
			break
		}
		outcome := outcomes[i]
		verdict := agentreport.IntelVerdict{Verdict: outcome.Status, Summary: termLine(outcome.Guidance, reportIntelSummaryMax)}
		if outcome.Status == "matched" && outcome.Risk != "" {
			verdict.Verdict = outcome.Risk
		}
		if outcome.Status == "matched" && (item.Basis == intel.BasisSkillName || item.Basis == intel.BasisServerName ||
			intel.IsPrivateBasis(item.Basis) || outcome.MatchedBy == "text") {
			verdict.NameOnly = true
		}
		verdict.Verdict = termLine(verdict.Verdict, 32)
		for _, source := range item.Sources {
			key := agentreport.IntelKey(item.Kind, source.Name)
			if prev, ok := out[key]; ok && intelRank(prev.Verdict) >= intelRank(verdict.Verdict) {
				continue
			}
			out[key] = verdict
		}
	}
	return out
}

// reportIntelSummaryMax bounds the Intel guidance the report keeps for each verdict.
const reportIntelSummaryMax = 200

func intelRank(verdict string) int {
	switch strings.ToLower(verdict) {
	case "critical", "malicious":
		return 5
	case "high":
		return 4
	case "medium":
		return 3
	case "low":
		return 2
	case "benign":
		return 1
	}
	return 0
}

func init() {
	reportCmd.Flags().BoolVar(&reportOpts.userMode, "user", true, "Use per-user endpoint paths")
	reportCmd.Flags().BoolVar(&reportOpts.systemMode, "system", false, "Use system endpoint paths")
	reportCmd.Flags().StringVar(&reportOpts.logPath, "log-path", "", "Runtime JSONL log path (default: resolved from config)")
	reportCmd.Flags().StringVar(&reportOpts.rulesDir, "rules", "", "Rule directory to scan with, instead of the store and baseline")
	reportCmd.Flags().StringVar(&reportOpts.pricingFile, "pricing-file", "", "Pricing overrides file for the spend estimate (default: the endpoint's overrides.json)")
	reportCmd.Flags().IntVar(&reportOpts.days, "days", reportDefaultDays, "How many days back to summarize")
	reportCmd.Flags().BoolVar(&reportOpts.jsonOutput, "json", false, "Output the report as JSON")
	reportCmd.Flags().BoolVar(&reportOpts.intel, "intel", false, "Also check configured MCP servers and skills against Beacon Intel (one network request)")
	reportCmd.Flags().IntVar(&reportOpts.top, "top", 5, "Rows to show per section")
	rootCmd.AddCommand(reportCmd)
}
