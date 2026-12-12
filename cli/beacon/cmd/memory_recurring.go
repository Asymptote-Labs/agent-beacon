package cmd

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/dashboard"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/learning"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

var (
	memoryRecurringSince       string
	memoryRecurringMinSessions int
	memoryRecurringMinDays     int
)

var memoryCandidatesFromFailuresCmd = &cobra.Command{
	Use:   "from-failures",
	Short: "Create candidates from recurring resolved failures",
	Long: `Mine the local runtime log for failures that recur across sessions and have
the same observed resolution. Candidates are grouped by normalized failure signature
and project, and always wait for review. Existing groups are left unchanged.`,
	Args:         cobra.NoArgs,
	SilenceUsage: true,
	RunE:         runMemoryCandidatesFromFailures,
}

type memoryRecurringResult struct {
	Scanned      int                                    `json:"scanned"`
	Failures     int                                    `json:"failures"`
	Resolved     int                                    `json:"resolved"`
	Inconsistent int                                    `json:"inconsistent"`
	Candidates   []asymptoteobserve.LearningCandidateV1 `json:"candidates"`
}

type memoryRecurringProjectGroup struct {
	project asymptoteobserve.LearningProjectV1
	phases  []asymptoteobserve.PhaseView
}

func runMemoryCandidatesFromFailures(cmd *cobra.Command, _ []string) error {
	since, err := parseMemoryTime("since", memoryRecurringSince)
	if err != nil {
		return err
	}
	if memoryRecurringMinSessions < 1 {
		return fmt.Errorf("min-sessions must be at least 1")
	}
	if memoryRecurringMinDays < 1 {
		return fmt.Errorf("min-days must be at least 1")
	}
	events, err := dashboard.ReadScanEventsWithFallbackIDs(memoryLogPath(), "")
	if err != nil {
		return err
	}
	groups := map[string]*memoryRecurringProjectGroup{}
	projects := map[string]asymptoteobserve.LearningProjectV1{}
	phases := learning.RecurringFailurePhases(events)
	sessionGroups := map[string]*memoryRecurringProjectGroup{}
	// A session belongs to one project. Pick its first phase that identifies a
	// repository or working directory before assigning any of its phases, so a
	// capture path changing repository spelling cannot split the failure from its fix.
	for _, phase := range phases {
		sessionKey := memoryRecurringSessionKey(phase.Event)
		if sessionKey == "" || sessionGroups[sessionKey] != nil || !memoryRecurringHasProject(phase.Event) {
			continue
		}
		group, err := memoryRecurringGroup(groups, projects, phase.Event)
		if err != nil {
			return err
		}
		sessionGroups[sessionKey] = group
	}
	for _, phase := range phases {
		sessionKey := memoryRecurringSessionKey(phase.Event)
		group := sessionGroups[sessionKey]
		if group == nil {
			var err error
			group, err = memoryRecurringGroup(groups, projects, phase.Event)
			if err != nil {
				return err
			}
			if sessionKey != "" {
				sessionGroups[sessionKey] = group
			}
		}
		group.phases = append(group.phases, phase)
	}

	projectIDs := make([]string, 0, len(groups))
	for projectID := range groups {
		projectIDs = append(projectIDs, projectID)
	}
	sort.Strings(projectIDs)
	result := memoryRecurringResult{}
	store := memoryStore()
	for _, projectID := range projectIDs {
		group := groups[projectID]
		candidates, counts := learning.CandidatesFromRecurringFailures(group.project, group.phases, learning.RecurringFailureOptions{
			MinSessions: memoryRecurringMinSessions,
			MinDays:     memoryRecurringMinDays,
			Since:       since,
		})
		result.Scanned += counts.Scanned
		result.Failures += counts.Failures
		result.Resolved += counts.Resolved
		result.Inconsistent += counts.Inconsistent
		for _, candidate := range candidates {
			stored, err := store.InsertCandidate(candidate)
			if err != nil {
				return err
			}
			result.Candidates = append(result.Candidates, stored)
		}
	}

	if memoryOpts.jsonOutput {
		if result.Candidates == nil {
			result.Candidates = []asymptoteobserve.LearningCandidateV1{}
		}
		encoder := json.NewEncoder(cmd.OutOrStdout())
		encoder.SetIndent("", "  ")
		return encoder.Encode(result)
	}
	for _, candidate := range result.Candidates {
		fmt.Fprintf(cmd.OutOrStdout(), "%s\t%s\t%s\t%s\n", candidate.ID, candidate.State, candidate.Kind, candidate.Title)
	}
	fmt.Fprintf(cmd.OutOrStdout(), "%d candidate group(s) from %d resolved failure(s) across %d merged phase(s).\n", len(result.Candidates), result.Resolved, result.Scanned)
	if result.Inconsistent > 0 {
		fmt.Fprintf(cmd.ErrOrStderr(), "warning: %d recurring failure group(s) had inconsistent resolutions and produced no candidate\n", result.Inconsistent)
	}
	return nil
}

func memoryRecurringSessionKey(event asymptoteobserve.Event) string {
	if event.Session == nil || strings.TrimSpace(event.Session.ID) == "" {
		return ""
	}
	return asymptoteobserve.HarnessFamily(asymptoteobserve.EventHarness(&event)) + "\x00" + strings.TrimSpace(event.Session.ID)
}

func memoryRecurringHasProject(event asymptoteobserve.Event) bool {
	return strings.TrimSpace(event.Repository) != "" || event.Session != nil && strings.TrimSpace(event.Session.WorkingDirectory) != ""
}

func memoryRecurringGroup(groups map[string]*memoryRecurringProjectGroup, projects map[string]asymptoteobserve.LearningProjectV1, event asymptoteobserve.Event) (*memoryRecurringProjectGroup, error) {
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
		group = &memoryRecurringProjectGroup{project: project}
		groups[project.ID] = group
	}
	return group, nil
}

func init() {
	memoryCandidatesCmd.AddCommand(memoryCandidatesFromFailuresCmd)
	memoryCandidatesFromFailuresCmd.Flags().BoolVar(&memoryOpts.userMode, "user", true, "Use per-user endpoint paths")
	memoryCandidatesFromFailuresCmd.Flags().BoolVar(&memoryOpts.systemMode, "system", false, "Use system endpoint paths")
	memoryCandidatesFromFailuresCmd.Flags().StringVar(&memoryOpts.logPath, "log-path", "", "Runtime JSONL log path")
	memoryCandidatesFromFailuresCmd.Flags().BoolVar(&memoryOpts.jsonOutput, "json", false, "Print machine-readable JSON")
	memoryCandidatesFromFailuresCmd.Flags().StringVar(&memoryOpts.projectPath, "project", "", "Project path for memory scoping (defaults to each event's repository, then the current directory)")
	memoryCandidatesFromFailuresCmd.Flags().StringVar(&memoryRecurringSince, "since", "", "RFC3339 lower time bound, inclusive")
	memoryCandidatesFromFailuresCmd.Flags().IntVar(&memoryRecurringMinSessions, "min-sessions", learning.DefaultRecurringMinSessions, "Minimum distinct sessions")
	memoryCandidatesFromFailuresCmd.Flags().IntVar(&memoryRecurringMinDays, "min-days", learning.DefaultRecurringMinDays, "Minimum distinct UTC days")
}
