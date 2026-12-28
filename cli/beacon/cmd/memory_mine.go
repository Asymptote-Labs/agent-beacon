package cmd

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/dashboard"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/detect"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/learning"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

var (
	memoryMineSince   string
	memoryMineSession string
)

var memoryCandidatesMineCmd = &cobra.Command{
	Use:   "mine",
	Short: "Mine reviewable memory candidates locally from runtime traces",
	Long: `Read sessions from the local runtime log and create reviewable candidates from
structured outcome patterns without calling an evaluator or the network:

  - fail_then_fix:      a non-zero command followed by a related command that exited 0
  - tests_red_to_green: a failing test command that passed after file edits
  - user_correction:    a user prompt immediately correcting a preceding agent action
  - denied_approval:    a denied tool call followed by the alternative action used instead

Each candidate carries a normalized failure signature and redacted, size-bounded evidence.
Re-running on the same log creates no duplicates and preserves existing reviews.`,
	Args:         cobra.NoArgs,
	SilenceUsage: true,
	RunE:         runMemoryCandidatesMine,
}

type memoryMineResult struct {
	Scanned    int                                    `json:"scanned"`
	Sessions   int                                    `json:"sessions"`
	Created    int                                    `json:"created"`
	Existing   int                                    `json:"existing"`
	Counts     learning.MineCounts                    `json:"counts"`
	Candidates []asymptoteobserve.LearningCandidateV1 `json:"candidates"`
}

type memoryMineProjectGroup struct {
	project asymptoteobserve.LearningProjectV1
	phases  []asymptoteobserve.PhaseView
}

func runMemoryCandidatesMine(cmd *cobra.Command, _ []string) error {
	since, err := parseMemoryTime("since", memoryMineSince)
	if err != nil {
		return err
	}
	reports, err := dashboard.ReadScanEventsWithFallbackIDs(memoryLogPath(), "")
	if err != nil {
		return err
	}
	phases, _, at := detect.JudgedEvents(reports)
	if at != nil {
		sorted := make([]asymptoteobserve.PhaseView, len(phases))
		for i, k := range at {
			sorted[i] = phases[k]
		}
		phases = sorted
	}

	sessionFilter := strings.TrimSpace(memoryMineSession)
	// Group phases by session first so every event of one session resolves to the same project,
	// even if an individual event (such as an OTLP record) omits working_directory.
	sessionOrder := make([]string, 0)
	bySession := make(map[string][]asymptoteobserve.PhaseView)
	for _, phase := range phases {
		ev := phase.Event
		sk := mineSessionKey(ev)
		if sk == "" {
			continue
		}
		if sessionFilter != "" && !mineMatchesSession(ev, sessionFilter) {
			continue
		}
		if _, exists := bySession[sk]; !exists {
			sessionOrder = append(sessionOrder, sk)
		}
		bySession[sk] = append(bySession[sk], phase)
	}

	projectGroups := make(map[string]*memoryMineProjectGroup)
	projectCache := make(map[string]asymptoteobserve.LearningProjectV1)
	for _, sk := range sessionOrder {
		sessPhases := bySession[sk]
		project, err := resolveMineSessionProject(projectCache, sessPhases)
		if err != nil {
			return err
		}
		group := projectGroups[project.ID]
		if group == nil {
			group = &memoryMineProjectGroup{project: project}
			projectGroups[project.ID] = group
		}
		group.phases = append(group.phases, sessPhases...)
	}

	projectIDs := make([]string, 0, len(projectGroups))
	for id := range projectGroups {
		projectIDs = append(projectIDs, id)
	}
	sort.Strings(projectIDs)

	result := memoryMineResult{
		Scanned:  len(phases),
		Sessions: len(sessionOrder),
	}
	store := memoryStore()
	opts := learning.MineOptions{
		Since:   since,
		Session: sessionFilter,
	}
	for _, id := range projectIDs {
		group := projectGroups[id]
		candidates, counts := learning.MineCandidates(group.project, group.phases, opts)
		result.Counts.FailThenFix += counts.FailThenFix
		result.Counts.TestsRedToGreen += counts.TestsRedToGreen
		result.Counts.UserCorrection += counts.UserCorrection
		result.Counts.DeniedApproval += counts.DeniedApproval
		for _, candidate := range candidates {
			stored, created, err := store.InsertCandidateIfNew(candidate)
			if err != nil {
				return err
			}
			if created {
				result.Created++
			} else {
				result.Existing++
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
		fmt.Fprintf(cmd.OutOrStdout(), "%s\t%s\t%s\t%s\t%s\n", candidate.ID, candidate.State, candidate.Kind, candidate.FailureSignature, candidate.Title)
	}
	fmt.Fprintf(
		cmd.OutOrStdout(),
		"%d candidate(s) (%d new, %d existing) mined from %d pattern(s) across %d session(s) (%d scanned event(s)).\n",
		len(result.Candidates), result.Created, result.Existing, result.Counts.Total(), result.Sessions, result.Scanned,
	)
	return nil
}

func mineSessionKey(ev asymptoteobserve.Event) string {
	if ev.Session != nil && strings.TrimSpace(ev.Session.ID) != "" {
		return asymptoteobserve.EventHarness(&ev) + "\x00" + strings.TrimSpace(ev.Session.ID)
	}
	if ev.Trace != nil && strings.TrimSpace(ev.Trace.ID) != "" {
		return asymptoteobserve.TraceProjectionID(ev)
	}
	return ""
}

func mineMatchesSession(ev asymptoteobserve.Event, filter string) bool {
	if ev.Session != nil && strings.TrimSpace(ev.Session.ID) == filter {
		return true
	}
	if ev.Trace != nil && strings.TrimSpace(ev.Trace.ID) == filter {
		return true
	}
	return asymptoteobserve.TraceProjectionID(ev) == filter
}

func resolveMineSessionProject(cache map[string]asymptoteobserve.LearningProjectV1, phases []asymptoteobserve.PhaseView) (asymptoteobserve.LearningProjectV1, error) {
	projectPath := strings.TrimSpace(memoryOpts.projectPath)
	repoPath := ""
	for _, phase := range phases {
		ev := phase.Event
		if p := strings.TrimSpace(ev.Repository); p != "" {
			repoPath = p
			break
		}
		if ev.Session != nil && strings.TrimSpace(ev.Session.WorkingDirectory) != "" {
			repoPath = strings.TrimSpace(ev.Session.WorkingDirectory)
			break
		}
	}
	summary := asymptoteobserve.TraceSummaryV1{}
	cacheKey := "flag\x00" + projectPath
	if repoPath != "" {
		summary.Repository = &asymptoteobserve.TraceRepositoryV1{Path: repoPath}
		if projectPath == "" {
			cacheKey = "event\x00" + repoPath
		}
	} else if projectPath == "" {
		cacheKey = "cwd"
	}
	if project, ok := cache[cacheKey]; ok {
		return project, nil
	}
	project, err := learning.ProjectForTrace(projectPath, summary)
	if err != nil {
		return asymptoteobserve.LearningProjectV1{}, err
	}
	cache[cacheKey] = project
	return project, nil
}

func init() {
	memoryCandidatesCmd.AddCommand(memoryCandidatesMineCmd)
	memoryCandidatesMineCmd.Flags().BoolVar(&memoryOpts.userMode, "user", true, "Use per-user endpoint paths")
	memoryCandidatesMineCmd.Flags().BoolVar(&memoryOpts.systemMode, "system", false, "Use system endpoint paths")
	memoryCandidatesMineCmd.Flags().StringVar(&memoryOpts.logPath, "log-path", "", "Runtime JSONL log path")
	memoryCandidatesMineCmd.Flags().BoolVar(&memoryOpts.jsonOutput, "json", false, "Print machine-readable JSON")
	memoryCandidatesMineCmd.Flags().StringVar(&memoryOpts.projectPath, "project", "", "Project path for memory scoping (defaults to each session's repository, then the current directory)")
	memoryCandidatesMineCmd.Flags().StringVar(&memoryMineSince, "since", "", "RFC3339 lower time bound, inclusive")
	memoryCandidatesMineCmd.Flags().StringVar(&memoryMineSession, "session", "", "Restrict mining to one session ID or trace ID")
}
