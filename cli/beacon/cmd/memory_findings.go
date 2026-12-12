package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/dashboard"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/detect"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/learning"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/threatrules"
)

var memoryFindingsSince string
var memoryFindingsScan = detect.Scan

var memoryCandidatesFromFindingsCmd = &cobra.Command{
	Use:   "from-findings",
	Short: "Create gotcha candidates from scan findings and denied actions",
	Long: `Scan the runtime log and create gotcha candidates from rule findings, denied
approvals, and enforcing policy denies. Findings are grouped by rule and project;
denials are grouped by tool, target, and project. Existing groups are left unchanged.`,
	Args:         cobra.NoArgs,
	SilenceUsage: true,
	RunE:         runMemoryCandidatesFromFindings,
}

type memoryFindingsResult struct {
	Scanned    int                                    `json:"scanned"`
	Findings   int                                    `json:"findings"`
	Denials    int                                    `json:"denials"`
	Candidates []asymptoteobserve.LearningCandidateV1 `json:"candidates"`
}

type memoryFindingProjectGroup struct {
	project  asymptoteobserve.LearningProjectV1
	findings []threatrules.Finding
	phases   []asymptoteobserve.PhaseView
}

func runMemoryCandidatesFromFindings(cmd *cobra.Command, _ []string) error {
	since, err := parseMemoryTime("since", memoryFindingsSince)
	if err != nil {
		return err
	}
	reports, err := dashboard.ReadScanEventsWithFallbackIDs(memoryLogPath(), "")
	if err != nil {
		return err
	}
	report, err := memoryFindingsScan(memoryUserMode(), "", func() ([]asymptoteobserve.Event, error) {
		return reports, nil
	})
	noRules := false
	var noRulesErr *detect.NoRulesError
	if errors.As(err, &noRulesErr) {
		noRules = true
		report.Skipped = noRulesErr.Skipped
		report.Invalid = noRulesErr.Invalid
		fmt.Fprintf(cmd.ErrOrStderr(), "warning: no active threat rules; continuing with denied actions only: %v\n", err)
	} else if err != nil {
		return err
	}
	if !since.IsZero() {
		report.Findings = filterMemoryFindingsSince(report.Findings, since)
	}
	detect.WarnSkipped(cmd.ErrOrStderr(), report.Skipped, report.Invalid)
	warnOtherExcerptPlans(cmd, report)

	groups := make(map[string]*memoryFindingProjectGroup)
	projects := make(map[string]asymptoteobserve.LearningProjectV1)
	droppedFindings := 0
	for _, finding := range report.Findings {
		if len(finding.Events) == 0 {
			droppedFindings++
			continue
		}
		group, err := memoryFindingGroup(groups, projects, finding.Events[0])
		if err != nil {
			return err
		}
		group.findings = append(group.findings, finding)
	}
	phases, _, _ := detect.JudgedEvents(reports)
	phases = memoryPhasesSince(phases, since)
	for _, phase := range phases {
		event := phase.Event
		if !learning.DeniedFindingEvent(event) {
			continue
		}
		group, err := memoryFindingGroup(groups, projects, event)
		if err != nil {
			return err
		}
		group.phases = append(group.phases, phase)
	}

	projectIDs := make([]string, 0, len(groups))
	for projectID := range groups {
		projectIDs = append(projectIDs, projectID)
	}
	sort.Strings(projectIDs)
	result := memoryFindingsResult{Scanned: len(phases)}
	store := memoryStore()
	for _, projectID := range projectIDs {
		group := groups[projectID]
		candidates, counts := learning.CandidatesFromFindings(group.project, group.findings, group.phases)
		result.Findings += counts.Findings
		result.Denials += counts.Denials
		droppedFindings += counts.DroppedFindings
		for _, candidate := range candidates {
			stored, err := store.InsertCandidate(candidate)
			if err != nil {
				return err
			}
			result.Candidates = append(result.Candidates, stored)
		}
	}
	warnDroppedMemoryFindings(cmd.ErrOrStderr(), droppedFindings)

	if memoryOpts.jsonOutput {
		if result.Candidates == nil {
			result.Candidates = []asymptoteobserve.LearningCandidateV1{}
		}
		encoder := json.NewEncoder(cmd.OutOrStdout())
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(result); err != nil {
			return err
		}
	} else {
		for _, candidate := range result.Candidates {
			fmt.Fprintf(cmd.OutOrStdout(), "%s\t%s\t%s\t%s\n", candidate.ID, candidate.State, candidate.Kind, candidate.Title)
		}
		fmt.Fprintf(cmd.OutOrStdout(), "%d candidate group(s) from %d finding(s) and %d denied action(s) across %d scanned event(s).\n", len(result.Candidates), result.Findings, result.Denials, result.Scanned)
	}

	var scanErrs []error
	if len(report.Failed) > 0 {
		warnFailures(cmd, report.Failed)
		scanErrs = append(scanErrs, fmt.Errorf("scan incomplete: %d rule(s) could not be evaluated on every event", len(report.Failed)))
	}
	if !noRules {
		if err := detect.InvalidRulesError(report.Invalid); err != nil {
			scanErrs = append(scanErrs, fmt.Errorf("scan incomplete: %w", err))
		}
	}
	return errors.Join(scanErrs...)
}

func memoryPhasesSince(phases []asymptoteobserve.PhaseView, since time.Time) []asymptoteobserve.PhaseView {
	if since.IsZero() {
		return phases
	}
	kept := phases[:0]
	for _, phase := range phases {
		at, err := asymptoteobserve.ParseTimestamp(phase.Event.Timestamp)
		if err == nil && !at.Before(since) {
			kept = append(kept, phase)
		}
	}
	return kept
}

func filterMemoryFindingsSince(findings []threatrules.Finding, since time.Time) []threatrules.Finding {
	if since.IsZero() {
		return findings
	}
	kept := findings[:0]
	for _, finding := range findings {
		for _, event := range finding.Events {
			at, err := asymptoteobserve.ParseTimestamp(event.Timestamp)
			if err == nil && !at.Before(since) {
				kept = append(kept, finding)
				break
			}
		}
	}
	return kept
}

func memoryFindingGroup(groups map[string]*memoryFindingProjectGroup, projects map[string]asymptoteobserve.LearningProjectV1, event asymptoteobserve.Event) (*memoryFindingProjectGroup, error) {
	summary := asymptoteobserve.TraceSummaryV1{}
	projectPath := strings.TrimSpace(memoryOpts.projectPath)
	cacheKey := "flag\x00" + projectPath
	if path := strings.TrimSpace(event.Repository); path != "" {
		summary.Repository = &asymptoteobserve.TraceRepositoryV1{Path: path}
		if projectPath == "" {
			cacheKey = "event\x00" + path
		}
	} else if event.Session != nil && strings.TrimSpace(event.Session.WorkingDirectory) != "" {
		summary.Repository = &asymptoteobserve.TraceRepositoryV1{Path: event.Session.WorkingDirectory}
		if projectPath == "" {
			cacheKey = "event\x00" + strings.TrimSpace(event.Session.WorkingDirectory)
		}
	} else if projectPath == "" {
		cacheKey = "cwd"
	}
	project, ok := projects[cacheKey]
	if !ok {
		var err error
		project, err = learning.ProjectForTrace(projectPath, summary)
		if err != nil {
			return nil, err
		}
		projects[cacheKey] = project
	}
	group := groups[project.ID]
	if group == nil {
		group = &memoryFindingProjectGroup{project: project}
		groups[project.ID] = group
	}
	return group, nil
}

func warnDroppedMemoryFindings(out io.Writer, count int) {
	if count == 0 {
		return
	}
	noun := "scan findings"
	if count == 1 {
		noun = "scan finding"
	} else {
		noun = "scan findings"
	}
	fmt.Fprintf(out, "warning: %d %s had no usable evidence and produced no candidate\n", count, noun)
}

func init() {
	memoryCandidatesCmd.AddCommand(memoryCandidatesFromFindingsCmd)
	memoryCandidatesFromFindingsCmd.Flags().BoolVar(&memoryOpts.userMode, "user", true, "Use per-user endpoint paths")
	memoryCandidatesFromFindingsCmd.Flags().BoolVar(&memoryOpts.systemMode, "system", false, "Use system endpoint paths")
	memoryCandidatesFromFindingsCmd.Flags().StringVar(&memoryOpts.logPath, "log-path", "", "Runtime JSONL log path")
	memoryCandidatesFromFindingsCmd.Flags().BoolVar(&memoryOpts.jsonOutput, "json", false, "Print machine-readable JSON")
	memoryCandidatesFromFindingsCmd.Flags().StringVar(&memoryOpts.projectPath, "project", "", "Project path for memory scoping (defaults to each event's repository, then the current directory)")
	memoryCandidatesFromFindingsCmd.Flags().StringVar(&memoryFindingsSince, "since", "", "RFC3339 lower time bound, inclusive")
}
