package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/dashboard"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/lifecycle"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/learning"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

var memoryOpts struct {
	userMode     bool
	systemMode   bool
	logPath      string
	jsonOutput   bool
	projectPath  string
	limit        int
	page         int
	query        string
	match        string
	harness      string
	traceID      string
	since        string
	until        string
	dryRun       bool
	rescore      bool
	evaluator    string
	jevEndpoint  string
	jevAPIKey    string
	jevModel     string
	costPerTrace float64
	subqEndpoint string
	subqAPIKey   string
	subqModel    string
	timeout      time.Duration
	state        string
	status       string
	kind         string
	reason       string
	replacement  string
	force        bool
	keep         bool
	title        string
	body         string
	bodyFile     string
	applies      string
	tags         []string
	yes          bool
	history      bool
	updates      string
}

// Test seams for the approve and install confirmations.
var (
	memoryIsTTY             = func() bool { return isTerminal(os.Stdin) }
	memoryStdin   io.Reader = os.Stdin
	memoryHomeDir           = os.UserHomeDir
)

var memoryCmd = &cobra.Command{
	Use:   "memory",
	Short: "Evaluate and review cross-harness agent memory",
}

var memoryListCmd = &cobra.Command{
	Use:          "list",
	Short:        "List approved project memory",
	SilenceUsage: true,
	RunE:         runMemoryList,
}

var memoryShowCmd = &cobra.Command{
	Use:          "show <memory-id>",
	Short:        "Show one approved memory item",
	Args:         cobra.ExactArgs(1),
	SilenceUsage: true,
	RunE:         runMemoryShow,
}

var memoryEditCmd = &cobra.Command{
	Use:   "edit <memory-id>",
	Short: "Edit an approved memory, keeping the previous text as an earlier version",
	Long: `Edit an approved memory by writing its next version.

The new version keeps the memory's lineage and candidate, takes the next version
number, and becomes the one list, search, MCP and skills read; the version it
replaces is kept and shown by "memory show --history". Fields you do not pass keep
their current value, and --tag replaces the current tags. Only the latest version
of a memory that is not retired can be edited.`,
	Args:         cobra.ExactArgs(1),
	SilenceUsage: true,
	RunE:         runMemoryEdit,
}

var memoryRetireCmd = &cobra.Command{
	Use:          "retire <memory-id>",
	Short:        "Retire an approved memory that is wrong or obsolete, without naming a replacement",
	Args:         cobra.ExactArgs(1),
	SilenceUsage: true,
	RunE:         runMemoryRetire,
}

var memoryEvaluationsCmd = &cobra.Command{
	Use:   "evaluations",
	Short: "Run and inspect local trace evaluations",
}

var memoryEvaluationsRunCmd = &cobra.Command{
	Use:          "run",
	Short:        "Evaluate local traces with Jev or SubQ",
	SilenceUsage: true,
	RunE:         runMemoryEvaluationsRun,
}

var memoryEvaluationsListCmd = &cobra.Command{
	Use:          "list",
	Short:        "List persisted trace evaluations",
	SilenceUsage: true,
	RunE:         runMemoryEvaluationsList,
}

var memoryEvaluationsShowCmd = &cobra.Command{
	Use:          "show <evaluation-id>",
	Short:        "Show one persisted trace evaluation",
	Args:         cobra.ExactArgs(1),
	SilenceUsage: true,
	RunE:         runMemoryEvaluationsShow,
}

var memoryCandidatesCmd = &cobra.Command{
	Use:   "candidates",
	Short: "Review extracted memory candidates",
}

var memoryCandidatesListCmd = &cobra.Command{
	Use:          "list",
	Short:        "List memory candidates",
	SilenceUsage: true,
	RunE:         runMemoryCandidatesList,
}

var memoryCandidatesShowCmd = &cobra.Command{
	Use:          "show <candidate-id>",
	Short:        "Show one memory candidate",
	Args:         cobra.ExactArgs(1),
	SilenceUsage: true,
	RunE:         runMemoryCandidatesShow,
}

var memoryCandidatesCreateCmd = &cobra.Command{
	Use:   "create",
	Short: "Write a memory candidate for a trace you have reviewed",
	Long: `Write a memory candidate for a trace you have reviewed.

Unlike "evaluations run", no evaluator is involved: you read the trace and state the
lesson. The candidate records the trace and its events as evidence and waits for
"candidates approve" like any other. Memory is scoped to the trace's repository when
it recorded one, otherwise to --project or the current directory.`,
	SilenceUsage: true,
	RunE:         runMemoryCandidatesCreate,
}

var memoryCandidatesApproveCmd = &cobra.Command{
	Use:   "approve <candidate-id>",
	Short: "Approve a candidate into project memory",
	Long: `Approve a candidate into project memory.

Approving is a person's decision: the memory is served to every later agent in the project.
On a terminal, approve shows the memory exactly as it will be stored and asks for
confirmation; without a terminal, or in CI, it needs --yes, which states that a person has
read and approved that memory. Text a terminal would not show (escape sequences,
bidirectional overrides, zero-width and tag characters) is refused in every reviewed field.`,
	Args:         cobra.ExactArgs(1),
	SilenceUsage: true,
	RunE:         runMemoryCandidatesApprove,
}

var memoryCandidatesRejectCmd = &cobra.Command{
	Use:          "reject <candidate-id>",
	Short:        "Reject a memory candidate",
	Args:         cobra.ExactArgs(1),
	SilenceUsage: true,
	RunE:         runMemoryCandidatesReject,
}

var memoryCandidatesSupersedeCmd = &cobra.Command{
	Use:          "supersede <candidate-id>",
	Short:        "Mark a candidate as superseded by approved memory",
	Args:         cobra.ExactArgs(1),
	SilenceUsage: true,
	RunE:         runMemoryCandidatesSupersede,
}

var memorySkillsCmd = &cobra.Command{
	Use:   "skills",
	Short: "Preview, install, list, and sync approved memory as Agent Skills",
}

var memorySkillsListCmd = &cobra.Command{
	Use:   "list",
	Short: "List installed memory skills and whether each is current",
	Long: `List the Agent Skills that beacon memory skills install wrote into the project's
.agents/skills, with the memory each came from and a status:

  current     re-rendering the memory gives the installed file
  stale       the memory exists but the file differs; run skills sync to update it
  superseded  the memory was superseded; run skills sync to replace it
  retired     the memory was retired; run skills sync to remove it
  missing     the memory is not in this machine's memory store, such as a teammate's install

Skills without Beacon provenance are skipped. The command only reads: it never writes or
deletes a file.`,
	Args:         cobra.NoArgs,
	SilenceUsage: true,
	RunE:         runMemorySkillsList,
}

var memorySkillsPreviewCmd = &cobra.Command{
	Use:          "preview <candidate-id>",
	Short:        "Preview the Agent Skill for an approved candidate",
	Args:         cobra.ExactArgs(1),
	SilenceUsage: true,
	RunE:         runMemorySkillsPreview,
}

var memorySkillsInstallCmd = &cobra.Command{
	Use:   "install <candidate-id>",
	Short: "Install the Agent Skill for an approved candidate",
	Long: `Install the Agent Skill for an approved candidate into the project's .agents/skills.

Install asks for confirmation on a terminal; without one, or in CI, it needs --yes. It writes
only inside the project: a link anywhere on the skill's path (.agents, .agents/skills, the
skill's directory or SKILL.md) is refused. A memory whose project is the home directory (a
session started there) or one of its ancestors is refused unless --project names the
destination, since a skill there is read by every project under it.`,
	Args:         cobra.ExactArgs(1),
	SilenceUsage: true,
	RunE:         runMemorySkillsInstall,
}

var memorySkillsSyncCmd = &cobra.Command{
	Use:   "sync",
	Short: "Sync installed memory skills with the memory store",
	Long: `Re-render stale Beacon memory skills and replace skills whose memory was
superseded. Only SKILL.md files carrying Beacon memory provenance are changed.

With --dry-run, report the changes without writing or asking. With --keep, retired and
superseded skills and stale skills under an old slug are only reported; in-place stale
skills are synchronized. On a terminal, a real sync shows every planned change and asks once;
without a terminal, or in CI, it needs --yes after a person approves that plan.`,
	Args:         cobra.NoArgs,
	SilenceUsage: true,
	RunE:         runMemorySkillsSync,
}

type skippedEvaluation struct {
	TraceID      string                             `json:"trace_id"`
	Title        string                             `json:"title,omitempty"`
	EvaluationID string                             `json:"evaluation_id"`
	Project      asymptoteobserve.LearningProjectV1 `json:"project"`
	Reason       string                             `json:"reason"`
}

// evaluationRunResult reports one `evaluations run`. Project is set only when --project
// pinned every trace to one project; otherwise each trace is scoped to its own
// repository, and the project lives on each preview, skipped entry, and evaluation instead.
type evaluationRunResult struct {
	DryRun           bool                                    `json:"dry_run"`
	Project          *asymptoteobserve.LearningProjectV1     `json:"project,omitempty"`
	StorePath        string                                  `json:"store_path"`
	TraceCount       int                                     `json:"trace_count"`
	SkippedCount     int                                     `json:"skipped_count"`
	EstimatedCalls   int                                     `json:"estimated_calls"`
	EstimatedCostUSD float64                                 `json:"estimated_cost_usd"`
	Previews         []learning.EvaluationPreview            `json:"previews,omitempty"`
	Skipped          []skippedEvaluation                     `json:"skipped,omitempty"`
	Evaluations      []asymptoteobserve.LearningEvaluationV1 `json:"evaluations,omitempty"`
	Candidates       []asymptoteobserve.LearningCandidateV1  `json:"candidates,omitempty"`
}

func init() {
	rootCmd.AddCommand(memoryCmd)
	memoryCmd.AddCommand(memoryListCmd)
	memoryCmd.AddCommand(memoryShowCmd)
	memoryCmd.AddCommand(memoryEditCmd)
	memoryCmd.AddCommand(memoryRetireCmd)
	memoryCmd.AddCommand(memoryEvaluationsCmd)
	memoryCmd.AddCommand(memoryCandidatesCmd)
	memoryCmd.AddCommand(memorySkillsCmd)
	memoryEvaluationsCmd.AddCommand(memoryEvaluationsRunCmd)
	memoryEvaluationsCmd.AddCommand(memoryEvaluationsListCmd)
	memoryEvaluationsCmd.AddCommand(memoryEvaluationsShowCmd)
	memoryCandidatesCmd.AddCommand(memoryCandidatesListCmd)
	memoryCandidatesCmd.AddCommand(memoryCandidatesShowCmd)
	memoryCandidatesCmd.AddCommand(memoryCandidatesCreateCmd)
	memoryCandidatesCmd.AddCommand(memoryCandidatesApproveCmd)
	memoryCandidatesCmd.AddCommand(memoryCandidatesRejectCmd)
	memoryCandidatesCmd.AddCommand(memoryCandidatesSupersedeCmd)
	memorySkillsCmd.AddCommand(memorySkillsPreviewCmd)
	memorySkillsCmd.AddCommand(memorySkillsInstallCmd)
	memorySkillsCmd.AddCommand(memorySkillsListCmd)
	memorySkillsCmd.AddCommand(memorySkillsSyncCmd)

	for _, c := range []*cobra.Command{memoryListCmd, memoryShowCmd, memoryEditCmd, memoryRetireCmd, memoryEvaluationsRunCmd, memoryEvaluationsListCmd, memoryEvaluationsShowCmd, memoryCandidatesListCmd, memoryCandidatesShowCmd, memoryCandidatesCreateCmd, memoryCandidatesApproveCmd, memoryCandidatesRejectCmd, memoryCandidatesSupersedeCmd, memorySkillsPreviewCmd, memorySkillsInstallCmd, memorySkillsListCmd, memorySkillsSyncCmd} {
		c.Flags().BoolVar(&memoryOpts.userMode, "user", true, "Use per-user endpoint paths")
		c.Flags().BoolVar(&memoryOpts.systemMode, "system", false, "Use system endpoint paths")
		c.Flags().StringVar(&memoryOpts.logPath, "log-path", "", "Runtime JSONL log path")
		c.Flags().BoolVar(&memoryOpts.jsonOutput, "json", false, "Print machine-readable JSON")
		projectHelp := "Project path for memory scoping (defaults to the trace's repository, then the current directory)"
		switch c {
		case memorySkillsPreviewCmd, memorySkillsInstallCmd, memorySkillsListCmd, memorySkillsSyncCmd:
			projectHelp = "Project path for skills (defaults to the current repository, then the current directory)"
		}
		c.Flags().StringVar(&memoryOpts.projectPath, "project", "", projectHelp)
	}
	memoryCandidatesCreateCmd.Flags().StringVar(&memoryOpts.traceID, "trace", "", "Trace ID the lesson was learned from (required)")
	_ = memoryCandidatesCreateCmd.MarkFlagRequired("trace")
	memoryCandidatesCreateCmd.Flags().StringVar(&memoryOpts.title, "title", "", "Title for the memory (required)")
	memoryCandidatesCreateCmd.Flags().StringVar(&memoryOpts.body, "body", "", "Lesson text (required unless --body-file is given)")
	memoryCandidatesCreateCmd.Flags().StringVar(&memoryOpts.bodyFile, "body-file", "", "Read the lesson text from a file, or - for stdin")
	memoryCandidatesCreateCmd.Flags().StringVar(&memoryOpts.applies, "applicability", "", "When the memory applies, such as \"when package smoke fails on macOS\"")
	memoryCandidatesCreateCmd.Flags().StringVar(&memoryOpts.kind, "kind", "", "Memory kind: workflow, correction, debugging_pattern, gotcha, or convention (required)")
	memoryCandidatesCreateCmd.Flags().StringSliceVar(&memoryOpts.tags, "tag", nil, "Tag for the memory; repeat or comma-separate (defaults to beacon, the kind, and the harness)")
	for _, c := range []*cobra.Command{memoryListCmd, memoryEvaluationsRunCmd, memoryEvaluationsListCmd, memoryCandidatesListCmd} {
		c.Flags().IntVar(&memoryOpts.limit, "limit", 25, "Limit returned traces or evaluations")
		c.Flags().IntVar(&memoryOpts.page, "page", 1, "Page number for collection output")
		c.Flags().StringVarP(&memoryOpts.query, "query", "q", "", "Free-text query")
	}
	memoryCandidatesListCmd.Flags().StringVar(&memoryOpts.state, "state", "", "Filter candidates by state: "+strings.Join(learning.CandidateStates, ", "))
	memoryCandidatesListCmd.Flags().StringVar(&memoryOpts.kind, "kind", "", "Filter candidates by memory kind: "+strings.Join(learning.MemoryKinds, ", "))
	memoryListCmd.Flags().StringVar(&memoryOpts.kind, "kind", "", "Filter approved memory by kind: "+strings.Join(learning.MemoryKinds, ", "))
	memoryListCmd.Flags().StringSliceVar(&memoryOpts.tags, "tag", nil, "Filter approved memory by tag; repeat or comma-separate to require every tag")
	memoryListCmd.Flags().StringVar(&memoryOpts.match, "match", learning.MatchAny, "Memory query matching: any (ranked) or all (legacy substring)")
	memoryEvaluationsListCmd.Flags().StringVar(&memoryOpts.status, "status", "", "Filter evaluations by status: "+strings.Join(learning.EvaluationStatuses, ", "))
	memoryCandidatesApproveCmd.Flags().StringVar(&memoryOpts.title, "title", "", "Title for the approved memory (defaults to the candidate title)")
	memoryCandidatesApproveCmd.Flags().StringVar(&memoryOpts.body, "body", "", "Lesson text for the approved memory (defaults to the candidate body)")
	memoryCandidatesApproveCmd.Flags().StringVar(&memoryOpts.bodyFile, "body-file", "", "Read the lesson text from a file, or - for stdin")
	memoryCandidatesApproveCmd.Flags().StringVar(&memoryOpts.applies, "applicability", "", "When the memory applies, such as \"when package smoke fails on macOS\"")
	memoryCandidatesApproveCmd.Flags().StringVar(&memoryOpts.kind, "kind", "", "Memory kind: workflow, correction, debugging_pattern, gotcha, or convention")
	memoryCandidatesApproveCmd.Flags().StringSliceVar(&memoryOpts.tags, "tag", nil, "Tag for the approved memory; repeat or comma-separate (replaces the candidate tags)")
	memoryCandidatesApproveCmd.Flags().StringVar(&memoryOpts.updates, "updates", "", "Approve the candidate as the next version of this approved memory instead of as a separate memory")
	for _, c := range []*cobra.Command{memoryCandidatesApproveCmd, memoryCandidatesRejectCmd, memoryCandidatesSupersedeCmd} {
		c.Flags().StringVar(&memoryOpts.reason, "reason", "", "Review reason recorded with the candidate")
	}
	memoryCandidatesSupersedeCmd.Flags().StringVar(&memoryOpts.replacement, "replacement", "", "Approved memory ID that supersedes this candidate")
	memoryRetireCmd.Flags().StringVar(&memoryOpts.reason, "reason", "", "Reason the memory was retired")
	memoryEditCmd.Flags().StringVar(&memoryOpts.title, "title", "", "New title (defaults to the current title)")
	memoryEditCmd.Flags().StringVar(&memoryOpts.body, "body", "", "New lesson text (defaults to the current body)")
	memoryEditCmd.Flags().StringVar(&memoryOpts.bodyFile, "body-file", "", "Read the new lesson text from a file, or - for stdin")
	memoryEditCmd.Flags().StringVar(&memoryOpts.applies, "applicability", "", "When the memory applies, such as \"when package smoke fails on macOS\"")
	memoryEditCmd.Flags().StringVar(&memoryOpts.kind, "kind", "", "Memory kind: workflow, correction, debugging_pattern, gotcha, or convention")
	memoryEditCmd.Flags().StringSliceVar(&memoryOpts.tags, "tag", nil, "Tag for the memory; repeat or comma-separate (replaces the current tags)")
	memoryEditCmd.Flags().StringVar(&memoryOpts.reason, "reason", "", "Why the memory was edited, recorded with the new version")
	memoryShowCmd.Flags().BoolVar(&memoryOpts.history, "history", false, "Show every version of the memory, oldest first; the ID may name any version")
	memorySkillsInstallCmd.Flags().BoolVar(&memoryOpts.force, "force", false, "Overwrite an existing generated skill")
	memoryCandidatesApproveCmd.Flags().BoolVar(&memoryOpts.yes, "yes", false, "Approve without asking: a person has read and approved this memory")
	memoryEditCmd.Flags().BoolVar(&memoryOpts.yes, "yes", false, "Save without asking: a person has read and approved the new version")
	memorySkillsInstallCmd.Flags().BoolVar(&memoryOpts.yes, "yes", false, "Install without asking: a person has approved writing this skill")
	memorySkillsSyncCmd.Flags().BoolVar(&memoryOpts.dryRun, "dry-run", false, "Report changes without writing files")
	memorySkillsSyncCmd.Flags().BoolVar(&memoryOpts.keep, "keep", false, "Keep retired and superseded skills and stale skills installed under an old slug")
	memorySkillsSyncCmd.Flags().BoolVar(&memoryOpts.yes, "yes", false, "Sync without asking: a person has approved the planned skill changes")
	memoryEvaluationsRunCmd.Flags().StringVar(&memoryOpts.harness, "harness", "", "Filter traces by harness")
	memoryEvaluationsRunCmd.Flags().StringVar(&memoryOpts.traceID, "trace", "", "Evaluate a single trace ID")
	memoryEvaluationsRunCmd.Flags().StringVar(&memoryOpts.since, "since", "", "RFC3339 lower time bound, inclusive")
	memoryEvaluationsRunCmd.Flags().StringVar(&memoryOpts.until, "until", "", "RFC3339 upper time bound, inclusive")
	memoryEvaluationsRunCmd.Flags().BoolVar(&memoryOpts.dryRun, "dry-run", false, "Preview selected traces, evaluator calls, and estimated cost without writing evaluations")
	memoryEvaluationsRunCmd.Flags().BoolVar(&memoryOpts.rescore, "rescore", false, "Re-evaluate traces that already have a completed evaluation for this project and rubric")
	memoryEvaluationsRunCmd.Flags().StringVar(&memoryOpts.evaluator, "evaluator", "", "Evaluator provider: jev or subq (defaults to BEACON_EVALUATOR, then jev)")
	memoryEvaluationsRunCmd.Flags().StringVar(&memoryOpts.jevEndpoint, "jev-endpoint", "", "Jev System One endpoint (defaults to BEACON_JEV_ENDPOINT, then "+learning.DefaultJevEndpoint+")")
	memoryEvaluationsRunCmd.Flags().StringVar(&memoryOpts.jevAPIKey, "jev-api-key", "", "Jev API key (defaults to TYPESAFE_API_KEY, then BEACON_JEV_API_KEY)")
	memoryEvaluationsRunCmd.Flags().StringVar(&memoryOpts.jevModel, "jev-model", "", "Jev model name, such as jev-latest or a pinned Jev version (defaults to BEACON_JEV_MODEL, then "+learning.DefaultJevModel+")")
	memoryEvaluationsRunCmd.Flags().Float64Var(&memoryOpts.costPerTrace, "cost-per-trace", learning.DefaultCostPerTrace, "Estimated evaluator cost per trace in USD, for Jev or SubQ")
	// --jev-cost-per-trace is the pre-SubQ name, kept so existing scripts still work.
	memoryEvaluationsRunCmd.Flags().Float64Var(&memoryOpts.costPerTrace, "jev-cost-per-trace", learning.DefaultCostPerTrace, "Estimated evaluator cost per trace in USD")
	_ = memoryEvaluationsRunCmd.Flags().MarkDeprecated("jev-cost-per-trace", "use --cost-per-trace")
	memoryEvaluationsRunCmd.Flags().StringVar(&memoryOpts.subqEndpoint, "subq-endpoint", "", "SubQ Decisions API endpoint (defaults to BEACON_SUBQ_ENDPOINT, then "+learning.DefaultSubQEndpoint+")")
	memoryEvaluationsRunCmd.Flags().StringVar(&memoryOpts.subqAPIKey, "subq-api-key", "", "SubQ API key (defaults to SUBQ_API_KEY, then BEACON_SUBQ_API_KEY)")
	memoryEvaluationsRunCmd.Flags().StringVar(&memoryOpts.subqModel, "subq-model", "", "SubQ System One model name (defaults to BEACON_SUBQ_MODEL, then "+learning.DefaultSubQModel+")")
	memoryEvaluationsRunCmd.Flags().DurationVar(&memoryOpts.timeout, "timeout", 10*time.Second, "Evaluator request timeout")
}

func runMemoryList(cmd *cobra.Command, args []string) error {
	query, err := memoryQuery()
	if err != nil {
		return err
	}
	query.Kind = memoryOpts.kind
	query.Tags = memoryOpts.tags
	query.Match = memoryOpts.match
	memories, err := memoryStore().ListMemories(query)
	if err != nil {
		return err
	}
	project, err := learning.ResolveProject(memoryOpts.projectPath)
	if err != nil {
		return err
	}
	reviewed := learning.ReviewMemories(memories, project)
	if memoryOpts.jsonOutput {
		return json.NewEncoder(cmd.OutOrStdout()).Encode(reviewed)
	}
	for _, memory := range reviewed {
		if memory.Review != nil {
			fmt.Fprintf(cmd.OutOrStdout(), "%s\t%s\t%s\t%s\n", memory.ID, memory.Kind, memory.Title, memory.Review.Status)
			continue
		}
		fmt.Fprintf(cmd.OutOrStdout(), "%s\t%s\t%s\n", memory.ID, memory.Kind, memory.Title)
	}
	return nil
}

// memoryHistoryResult is memory show --history: every version of one memory, oldest first.
type memoryHistoryResult struct {
	LineageID string                              `json:"lineage_id"`
	LatestID  string                              `json:"latest_id"`
	Versions  []asymptoteobserve.LearningMemoryV1 `json:"versions"`
}

func runMemoryShowHistory(cmd *cobra.Command, id string) error {
	versions, ok, err := memoryStore().MemoryHistory(id)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("memory not found: %s", id)
	}
	lineageID, _ := asymptoteobserve.LearningMemoryLineage(versions[0])
	result := memoryHistoryResult{LineageID: lineageID, Versions: versions}
	for _, version := range versions {
		if version.SupersededBy == "" {
			result.LatestID = version.ID
		}
	}
	if memoryOpts.jsonOutput {
		return json.NewEncoder(cmd.OutOrStdout()).Encode(result)
	}
	out := cmd.OutOrStdout()
	fmt.Fprintf(out, "Lineage %s\n", lineageID)
	for _, version := range versions {
		_, number := asymptoteobserve.LearningMemoryLineage(version)
		state := "latest"
		switch {
		case version.RetiredAt != "":
			state = "retired"
		case version.SupersededBy != "":
			state = "superseded by " + version.SupersededBy
		}
		fmt.Fprintf(out, "\nv%d\t%s\t%s\t%s\n", number, version.ID, version.CreatedAt, state)
		fmt.Fprintln(out, version.Title)
		if version.EditReason != "" {
			fmt.Fprintln(out, "Reason "+version.EditReason)
		}
	}
	return nil
}

func runMemoryEdit(cmd *cobra.Command, args []string) error {
	if err := refuseMemoryBodyFromStdinWithoutYes(); err != nil {
		return err
	}
	edits, err := memoryApprovalEdits(cmd)
	if err != nil {
		return err
	}
	// An edit changes approved text that every later agent reads, so it is approved like a
	// candidate.
	if !memoryOpts.yes {
		preview, err := learning.PreviewEdit(memoryStore(), args[0], edits)
		if err != nil {
			return err
		}
		if err := confirmMemoryApproval(cmd.ErrOrStderr(), preview); err != nil {
			return err
		}
	}
	memory, err := learning.EditMemory(memoryStore(), args[0], memoryOpts.reason, edits)
	if err != nil {
		return err
	}
	if memoryOpts.jsonOutput {
		return json.NewEncoder(cmd.OutOrStdout()).Encode(memory)
	}
	fmt.Fprintf(cmd.OutOrStdout(), "Edited %s as version %d: %s\n", memory.PreviousVersionID, memory.Version, memory.ID)
	return nil
}

func runMemoryShow(cmd *cobra.Command, args []string) error {
	if memoryOpts.history {
		return runMemoryShowHistory(cmd, args[0])
	}
	memory, ok, err := memoryStore().GetMemory(args[0])
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("memory not found: %s", args[0])
	}
	// A superseded memory still fails, with --json too, so nothing reads an exit 0 as a lesson to
	// apply; the error names the replacement, so an old link still leads to the current lesson.
	if memory.SupersededBy != "" {
		return fmt.Errorf("memory %s was superseded by %s: run beacon memory show %s", memory.ID, memory.SupersededBy, memory.SupersededBy)
	}
	// A retired memory likewise fails, with --json too, so nothing reads an exit 0 as a lesson to
	// apply; the error gives the reason it was taken out of use when one was recorded.
	if memory.RetiredAt != "" {
		if memory.RetiredReason != "" {
			return fmt.Errorf("memory %s was retired: %s", memory.ID, memory.RetiredReason)
		}
		return fmt.Errorf("memory %s was retired", memory.ID)
	}
	project, err := learning.ResolveProject(memoryOpts.projectPath)
	if err != nil {
		return err
	}
	reviewed := learning.ReviewMemory(memory, project)
	reviewed.Retrieval = memoryRetrieval(cmd, memory)
	if memoryOpts.jsonOutput {
		return json.NewEncoder(cmd.OutOrStdout()).Encode(reviewed)
	}
	fmt.Fprintf(cmd.OutOrStdout(), "%s\t%s\n", reviewed.ID, reviewed.Kind)
	if reviewed.Review != nil {
		fmt.Fprintln(cmd.OutOrStdout(), "Review "+reviewed.Review.Status)
		fmt.Fprintln(cmd.OutOrStdout(), "Missing paths:")
		for _, path := range reviewed.Review.MissingPaths {
			fmt.Fprintln(cmd.OutOrStdout(), "  "+path)
		}
	}
	fmt.Fprintln(cmd.OutOrStdout(), reviewed.Title)
	if reviewed.Applicability != "" {
		fmt.Fprintln(cmd.OutOrStdout(), "Applies "+reviewed.Applicability)
	}
	if retrieval := reviewed.Retrieval; retrieval != nil {
		switch retrieval.Sessions {
		case 0:
			fmt.Fprintln(cmd.OutOrStdout(), "Retrieved through MCP in no sessions")
		case 1:
			fmt.Fprintf(cmd.OutOrStdout(), "Retrieved through MCP in 1 session, last %s\n", retrieval.LastRetrievedAt)
		default:
			fmt.Fprintf(cmd.OutOrStdout(), "Retrieved through MCP in %d sessions, last %s\n", retrieval.Sessions, retrieval.LastRetrievedAt)
		}
	}
	fmt.Fprintln(cmd.OutOrStdout())
	fmt.Fprintln(cmd.OutOrStdout(), reviewed.Body)
	for _, evidence := range reviewed.Evidence {
		fmt.Fprintf(cmd.OutOrStdout(), "\nTrace %s", evidence.TraceID)
		if evidence.Summary != "" {
			fmt.Fprintf(cmd.OutOrStdout(), ": %s", evidence.Summary)
		}
	}
	if len(reviewed.Evidence) > 0 {
		fmt.Fprintln(cmd.OutOrStdout())
	}
	return nil
}

// memoryRetrieval counts the sessions in which agents read memory, or an earlier version of it,
// through the memory MCP tools (learning.CountMemoryRetrievals). A log that cannot be read leaves
// the count out with a warning and never fails the show: the lesson is what the reader came for,
// and an agent following a link to it must still get it.
func memoryRetrieval(cmd *cobra.Command, memory asymptoteobserve.LearningMemoryV1) *learning.MemoryRetrieval {
	ids := []string{memory.ID}
	if versions, ok, err := memoryStore().MemoryHistory(memory.ID); err == nil && ok {
		ids = ids[:0]
		for _, version := range versions {
			ids = append(ids, version.ID)
		}
	}
	retrieval, err := learning.CountMemoryRetrievals(ids, memoryLinesNaming(memoryLogPath(), ids))
	if err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "warning: retrievals of %s were not counted: %v\n", memory.ID, err)
		return nil
	}
	return &retrieval
}

// memoryLinesNaming streams the events of the runtime log and its archives whose line contains
// one of ids, decoded and normalized as the dashboard reads every line (dashboard.StreamReports).
// Agents run memory show to recall a lesson, so it must not decode a log of hundreds of megabytes:
// a counted retrieval's result names the ID verbatim, and memory IDs are letters, digits and
// underscores, which JSON never escapes, so a line without the ID's bytes holds no retrieval of it.
// A line that does not parse is skipped, as every reader of the log skips it.
func memoryLinesNaming(logPath string, ids []string) func(func(asymptoteobserve.Event) error) error {
	needles := make([][]byte, 0, len(ids))
	for _, id := range ids {
		if id = strings.TrimSpace(id); id != "" {
			needles = append(needles, []byte(id))
		}
	}
	return func(fn func(asymptoteobserve.Event) error) error {
		return dashboard.EachLogLine(logPath, func(_ string, line []byte) error {
			named := false
			for _, needle := range needles {
				if bytes.Contains(line, needle) {
					named = true
					break
				}
			}
			if !named {
				return nil
			}
			var event asymptoteobserve.Event
			if json.Unmarshal(bytes.TrimSpace(line), &event) != nil {
				return nil
			}
			asymptoteobserve.NormalizeTraceEvent(&event)
			return fn(event)
		})
	}
}

func runMemoryRetire(cmd *cobra.Command, args []string) error {
	memory, err := learning.RetireMemory(memoryStore(), args[0], memoryOpts.reason)
	if err != nil {
		return err
	}
	if memoryOpts.jsonOutput {
		return json.NewEncoder(cmd.OutOrStdout()).Encode(memory)
	}
	if memory.RetiredReason != "" {
		fmt.Fprintf(cmd.OutOrStdout(), "Retired %s: %s\n", memory.ID, memory.RetiredReason)
	} else {
		fmt.Fprintf(cmd.OutOrStdout(), "Retired %s\n", memory.ID)
	}
	return nil
}

func sameTraceEvents(ids []string, events []asymptoteobserve.TraceEventV1) bool {
	if len(ids) != len(events) {
		return false
	}
	for i, event := range events {
		if ids[i] != event.ID {
			return false
		}
	}
	return true
}

func runMemoryEvaluationsRun(cmd *cobra.Command, args []string) error {
	store := memoryStore()
	inputs, err := selectedEvaluationInputs()
	if err != nil {
		return err
	}
	evaluatorOpts, err := evaluatorOptions()
	if err != nil {
		return err
	}
	rubricHash := learning.RubricHash()
	unitCost := evaluatorOpts.CostPerTrace
	if unitCost <= 0 {
		unitCost = learning.DefaultCostPerTrace
	}
	result := evaluationRunResult{
		DryRun:     memoryOpts.dryRun,
		StorePath:  store.Path(),
		TraceCount: len(inputs),
	}
	if strings.TrimSpace(memoryOpts.projectPath) != "" {
		project, err := learning.ResolveProject(memoryOpts.projectPath)
		if err != nil {
			return err
		}
		result.Project = &project
	}
	for _, input := range inputs {
		if !memoryOpts.rescore {
			existing, ok, err := store.GetEvaluationByTrace(input.Project.ID, input.Trace.Trace.ID, rubricHash)
			if err != nil {
				return err
			}
			if ok && existing.Status == asymptoteobserve.LearningEvaluationStatusCompleted &&
				sameTraceEvents(existing.Trace.EventIDs, input.Trace.Events) {
				result.Skipped = append(result.Skipped, skippedEvaluation{
					TraceID:      input.Trace.Trace.ID,
					Title:        input.Trace.Trace.Title,
					EvaluationID: existing.ID,
					Project:      input.Project,
					Reason:       "already evaluated",
				})
				continue
			}
		}
		input.DryRun = memoryOpts.dryRun
		if memoryOpts.dryRun {
			result.Previews = append(result.Previews, learning.Preview(input, evaluatorOpts))
			continue
		}
		ctx := cmd.Context()
		if ctx == nil {
			ctx = context.Background()
		}
		eval, err := learning.Evaluate(ctx, evaluatorOpts, input)
		if err != nil {
			// Kept so `evaluations list --status failed` finds the trace to retry; the batch
			// still stops here.
			return errors.Join(err, store.PutEvaluation(eval))
		}
		var candidatePtr *asymptoteobserve.LearningCandidateV1
		if candidate, ok := learning.CandidateFromEvaluation(eval); ok {
			candidatePtr = &candidate
		}
		stored, hasCandidate, err := store.PutEvaluationAndCandidate(eval, candidatePtr)
		if err != nil {
			return err
		}
		result.Evaluations = append(result.Evaluations, eval)
		if hasCandidate {
			result.Candidates = append(result.Candidates, stored)
		}
	}
	result.SkippedCount = len(result.Skipped)
	remaining := len(inputs) - result.SkippedCount
	result.EstimatedCalls = remaining
	result.EstimatedCostUSD = float64(remaining) * unitCost
	if memoryOpts.jsonOutput {
		return json.NewEncoder(cmd.OutOrStdout()).Encode(result)
	}
	if result.DryRun {
		if result.SkippedCount > 0 {
			fmt.Fprintf(cmd.OutOrStdout(), "Selected %d trace(s) (%d skipped); estimated %s calls: %d; estimated cost: $%.5f\n", result.TraceCount, result.SkippedCount, evaluatorDisplayName(evaluatorOpts.Provider), result.EstimatedCalls, result.EstimatedCostUSD)
		} else {
			fmt.Fprintf(cmd.OutOrStdout(), "Selected %d trace(s); estimated %s calls: %d; estimated cost: $%.5f\n", result.TraceCount, evaluatorDisplayName(evaluatorOpts.Provider), result.EstimatedCalls, result.EstimatedCostUSD)
		}
		for _, preview := range result.Previews {
			fmt.Fprintf(cmd.OutOrStdout(), "%s\t%s\t%s\t$%.5f\n", preview.TraceID, preview.Title, asymptoteobserve.FirstNonEmpty(preview.Project.Path, preview.Project.ID), preview.EstimatedCostUSD)
		}
		for _, item := range result.Skipped {
			fmt.Fprintf(cmd.OutOrStdout(), "Skipped: %s\t%s\t%s\t%s (%s)\n", item.TraceID, item.Title, asymptoteobserve.FirstNonEmpty(item.Project.Path, item.Project.ID), item.Reason, item.EvaluationID)
		}
		return nil
	}
	switch {
	case len(result.Evaluations) == 0 && result.SkippedCount > 0:
		fmt.Fprintf(cmd.OutOrStdout(), "Evaluated 0 trace(s) (%d skipped)\n", result.SkippedCount)
	case result.SkippedCount > 0:
		fmt.Fprintf(cmd.OutOrStdout(), "Evaluated %d trace(s) (%d skipped); wrote results to %s\n", len(result.Evaluations), result.SkippedCount, store.Path())
	default:
		fmt.Fprintf(cmd.OutOrStdout(), "Evaluated %d trace(s); wrote results to %s\n", len(result.Evaluations), store.Path())
	}
	for _, eval := range result.Evaluations {
		fmt.Fprintf(cmd.OutOrStdout(), "%s\t%s\t%.2f\t%s\n", eval.ID, eval.Trace.ID, eval.Score, eval.Status)
	}
	for _, item := range result.Skipped {
		fmt.Fprintf(cmd.OutOrStdout(), "Skipped: %s\t%s (%s)\n", item.TraceID, item.Reason, item.EvaluationID)
	}
	for _, eval := range result.Evaluations {
		if eval.Status != asymptoteobserve.LearningEvaluationStatusCompleted {
			continue
		}
		if ok, reason := learning.PromotionDecision(eval); !ok {
			fmt.Fprintf(cmd.OutOrStdout(), "Not promoted: %s (%s)\n", eval.ID, reason)
		}
	}
	for _, candidate := range result.Candidates {
		fmt.Fprintf(cmd.OutOrStdout(), "%s\t%s\t%s\n", candidate.ID, candidate.State, candidate.Kind)
	}
	return nil
}

func runMemoryEvaluationsList(cmd *cobra.Command, args []string) error {
	query, err := memoryQuery()
	if err != nil {
		return err
	}
	query.State = memoryOpts.status
	evals, err := memoryStore().ListEvaluations(query)
	if err != nil {
		return err
	}
	if memoryOpts.jsonOutput {
		return json.NewEncoder(cmd.OutOrStdout()).Encode(evals)
	}
	for _, eval := range evals {
		fmt.Fprintf(cmd.OutOrStdout(), "%s\t%s\t%s\t%.2f\t%s\n", eval.ID, eval.Trace.ID, eval.Status, eval.Score, eval.Trace.Title)
	}
	return nil
}

func runMemoryEvaluationsShow(cmd *cobra.Command, args []string) error {
	eval, ok, err := memoryStore().GetEvaluation(args[0])
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("evaluation not found: %s", args[0])
	}
	if memoryOpts.jsonOutput {
		return json.NewEncoder(cmd.OutOrStdout()).Encode(eval)
	}
	fmt.Fprintf(cmd.OutOrStdout(), "%s\t%s\t%s\t%.2f\n", eval.ID, eval.Trace.ID, eval.Status, eval.Score)
	for _, question := range eval.Questions {
		fmt.Fprintf(cmd.OutOrStdout(), "%s\t%.2f\t%.2f\t%s\n", question.ID, question.Probability, question.Confidence, learning.QuestionReason(question))
	}
	return nil
}

func runMemoryCandidatesList(cmd *cobra.Command, args []string) error {
	query, err := memoryCandidateQuery()
	if err != nil {
		return err
	}
	store := memoryStore()
	candidates, err := store.ListCandidates(query)
	if err != nil {
		return err
	}
	flagged, err := learning.FlagLikelyUpdates(store, candidates)
	if err != nil {
		return err
	}
	if memoryOpts.jsonOutput {
		return json.NewEncoder(cmd.OutOrStdout()).Encode(flagged)
	}
	for _, candidate := range flagged {
		fmt.Fprintf(cmd.OutOrStdout(), "%s\t%s\t%s\t%s\n", candidate.ID, candidate.State, candidate.Kind, candidate.Title)
		printLikelyUpdates(cmd, candidate)
	}
	return nil
}

// printLikelyUpdates names the approved memories a candidate looks like an update of, each with
// the approve command that writes the candidate as that memory's next version.
func printLikelyUpdates(cmd *cobra.Command, candidate learning.FlaggedCandidate) {
	for _, update := range candidate.LikelyUpdates {
		reasons := strings.ReplaceAll(strings.Join(update.Reasons, ", "), "_", " ")
		fmt.Fprintf(cmd.OutOrStdout(), "  likely update of %s (%s): %s\n", update.MemoryID, reasons,
			memoryApproveUpdateCommand(candidate.ID, update.MemoryID))
	}
}

// memoryApproveUpdateCommand is the approve command that writes a candidate as the next version
// of a memory, naming the memory store the candidate was read from.
func memoryApproveUpdateCommand(candidateID, memoryID string) string {
	args := []string{"beacon", "memory", "candidates", "approve", candidateID, "--updates", memoryID}
	if !memoryUserMode() {
		args = append(args, "--system")
	}
	if strings.TrimSpace(memoryOpts.logPath) != "" {
		args = append(args, "--log-path", memoryOpts.logPath)
	}
	return shellCommand(args...)
}

func runMemoryCandidatesShow(cmd *cobra.Command, args []string) error {
	candidate, ok, err := memoryStore().GetCandidate(args[0])
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("candidate not found: %s", args[0])
	}
	flagged, err := learning.FlagLikelyUpdates(memoryStore(), []asymptoteobserve.LearningCandidateV1{candidate})
	if err != nil {
		return err
	}
	if memoryOpts.jsonOutput {
		return json.NewEncoder(cmd.OutOrStdout()).Encode(flagged[0])
	}
	printCandidate(cmd, candidate)
	if len(flagged[0].LikelyUpdates) > 0 {
		fmt.Fprintln(cmd.OutOrStdout())
		printLikelyUpdates(cmd, flagged[0])
	}
	return nil
}

func runMemoryCandidatesCreate(cmd *cobra.Command, args []string) error {
	if strings.TrimSpace(memoryOpts.traceID) == "" {
		return fmt.Errorf("--trace is required")
	}
	lesson, err := memoryApprovalEdits(cmd)
	if err != nil {
		return err
	}
	show, ok, err := dashboard.ShowTrace(memoryLogPath(), memoryOpts.traceID, dashboard.TraceQuery{EventQuery: dashboard.EventQuery{NoLimit: true}})
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("trace not found: %s", memoryOpts.traceID)
	}
	project, err := learning.ProjectForTrace(memoryOpts.projectPath, show.Trace)
	if err != nil {
		return err
	}
	candidate, err := learning.CandidateFromTrace(project, show, lesson)
	if err != nil {
		return err
	}
	candidate, err = memoryStore().InsertCandidate(candidate)
	if err != nil {
		return err
	}
	if memoryOpts.jsonOutput {
		return json.NewEncoder(cmd.OutOrStdout()).Encode(candidate)
	}
	fmt.Fprintf(cmd.OutOrStdout(), "%s\t%s\t%s\t%s\n", candidate.ID, candidate.State, candidate.Kind, asymptoteobserve.FirstNonEmpty(candidate.Project.Path, candidate.Project.ID))
	return nil
}

func runMemoryCandidatesApprove(cmd *cobra.Command, args []string) error {
	if err := refuseMemoryBodyFromStdinWithoutYes(); err != nil {
		return err
	}
	edits, err := memoryApprovalEdits(cmd)
	if err != nil {
		return err
	}
	updates := strings.TrimSpace(memoryOpts.updates)
	if !memoryOpts.yes {
		var preview asymptoteobserve.LearningMemoryV1
		if updates != "" {
			preview, err = learning.PreviewUpdate(memoryStore(), args[0], updates, edits)
		} else {
			preview, err = learning.PreviewApproval(memoryStore(), args[0], edits)
		}
		if err != nil {
			return err
		}
		if err := confirmMemoryApproval(cmd.ErrOrStderr(), preview); err != nil {
			return err
		}
	}
	var (
		candidate asymptoteobserve.LearningCandidateV1
		memory    asymptoteobserve.LearningMemoryV1
	)
	if updates != "" {
		candidate, memory, err = learning.ApproveCandidateAsUpdate(memoryStore(), args[0], updates, memoryOpts.reason, edits)
	} else {
		candidate, memory, err = learning.ApproveCandidateWithEdits(memoryStore(), args[0], memoryOpts.reason, edits)
	}
	if err != nil {
		return err
	}
	if memoryOpts.jsonOutput {
		return json.NewEncoder(cmd.OutOrStdout()).Encode(map[string]interface{}{"candidate": candidate, "memory": memory})
	}
	if memory.PreviousVersionID != "" {
		fmt.Fprintf(cmd.OutOrStdout(), "Approved %s as version %d of %s: %s\n", candidate.ID, memory.Version, memory.PreviousVersionID, memory.ID)
		return nil
	}
	fmt.Fprintf(cmd.OutOrStdout(), "Approved %s as memory %s\n", candidate.ID, memory.ID)
	return nil
}

// memoryApprovalEdits collects the reviewer-authored fields for an approval.
// --body and --body-file are exclusive so it is never ambiguous which text was
// approved.
// refuseMemoryBodyFromStdinWithoutYes refuses --body-file - without --yes before standard input
// is read: the confirmation reads it too, and a person typing the lesson there would otherwise
// lose it to the refusal.
func refuseMemoryBodyFromStdinWithoutYes() error {
	if memoryOpts.bodyFile == "-" && !memoryOpts.yes {
		return errors.New("--body-file - reads the lesson from standard input, which the confirmation needs; pass --yes once a person has approved the memory, or read the body from a file")
	}
	return nil
}

func memoryApprovalEdits(cmd *cobra.Command) (learning.ApprovalEdits, error) {
	body := memoryOpts.body
	if memoryOpts.bodyFile != "" {
		if strings.TrimSpace(body) != "" {
			return learning.ApprovalEdits{}, fmt.Errorf("use --body or --body-file, not both")
		}
		var raw []byte
		var err error
		if memoryOpts.bodyFile == "-" {
			raw, err = io.ReadAll(cmd.InOrStdin())
		} else {
			raw, err = os.ReadFile(memoryOpts.bodyFile)
		}
		if err != nil {
			return learning.ApprovalEdits{}, fmt.Errorf("read --body-file: %w", err)
		}
		// A file saved with Windows line endings is the same lesson; a lone carriage return,
		// which can overwrite text on a terminal, is still refused by the approval.
		body = strings.ReplaceAll(string(raw), "\r\n", "\n")
	}
	return learning.ApprovalEdits{
		Title:         memoryOpts.title,
		Body:          body,
		Applicability: memoryOpts.applies,
		Kind:          memoryOpts.kind,
		Tags:          memoryOpts.tags,
	}, nil
}

func runMemoryCandidatesReject(cmd *cobra.Command, args []string) error {
	candidate, err := learning.RejectCandidate(memoryStore(), args[0], memoryOpts.reason)
	if err != nil {
		return err
	}
	if memoryOpts.jsonOutput {
		return json.NewEncoder(cmd.OutOrStdout()).Encode(candidate)
	}
	fmt.Fprintf(cmd.OutOrStdout(), "Rejected %s\n", candidate.ID)
	return nil
}

func runMemoryCandidatesSupersede(cmd *cobra.Command, args []string) error {
	candidate, err := learning.SupersedeCandidate(memoryStore(), args[0], memoryOpts.replacement, memoryOpts.reason)
	if err != nil {
		return err
	}
	if memoryOpts.jsonOutput {
		return json.NewEncoder(cmd.OutOrStdout()).Encode(candidate)
	}
	fmt.Fprintf(cmd.OutOrStdout(), "Superseded %s with %s\n", candidate.ID, candidate.SupersededBy)
	return nil
}

func runMemorySkillsPreview(cmd *cobra.Command, args []string) error {
	candidate, memory, err := learning.CandidateMemoryForSkill(memoryStore(), args[0])
	if err != nil {
		return err
	}
	content := learning.RenderSkill(candidate, memory)
	if err := learning.CheckSkillContent(content); err != nil {
		return err
	}
	// The preview names where install would write, so a person approving the install sees the
	// destination as well as the content.
	result := learning.SkillInstallResult{Slug: learning.SkillSlug(memory), Content: content}
	projectPath, projectErr := memorySkillsProjectPath()
	if projectErr == nil {
		result.Path = filepath.Join(projectPath, filepath.FromSlash(asymptoteobserve.LearningSkillPath(result.Slug)))
	}
	if memoryOpts.jsonOutput {
		return json.NewEncoder(cmd.OutOrStdout()).Encode(result)
	}
	fmt.Fprint(cmd.OutOrStdout(), content)
	if projectErr != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "\nNo install destination: %v\n", projectErr)
	} else {
		fmt.Fprintf(cmd.ErrOrStderr(), "\nInstall writes %s\n", result.Path)
	}
	return nil
}

func runMemorySkillsInstall(cmd *cobra.Command, args []string) error {
	candidate, memory, err := learning.CandidateMemoryForSkill(memoryStore(), args[0])
	if err != nil {
		return err
	}
	projectPath, err := memorySkillsProjectPath()
	if err != nil {
		return err
	}
	opts := learning.SkillInstallOptions{Force: memoryOpts.force}
	if !memoryOpts.yes {
		opts.Confirm = func(path, content string) error {
			return confirmMemorySkillInstall(cmd.ErrOrStderr(), memory, path, content)
		}
	}
	result, err := learning.InstallSkillWithOptions(projectPath, candidate, memory, opts)
	if err != nil {
		return err
	}
	if memoryOpts.jsonOutput {
		return json.NewEncoder(cmd.OutOrStdout()).Encode(result)
	}
	fmt.Fprintf(cmd.OutOrStdout(), "Installed %s\n", result.Path)
	return nil
}

func runMemorySkillsList(cmd *cobra.Command, args []string) error {
	projectPath, err := memorySkillsListProjectPath()
	if err != nil {
		return err
	}
	skills, err := learning.ListInstalledSkills(memoryStore(), projectPath)
	if err != nil {
		return err
	}
	if memoryOpts.jsonOutput {
		return json.NewEncoder(cmd.OutOrStdout()).Encode(skills)
	}
	var b strings.Builder
	if len(skills) == 0 {
		fmt.Fprintf(&b, "No Beacon memory skills installed in %s\n", projectPath)
	}
	for _, skill := range skills {
		path := skill.Path
		if rel, err := filepath.Rel(projectPath, skill.Path); err == nil {
			path = rel
		}
		fmt.Fprintf(&b, "%s\t%s\t%s\n", skill.Status, skill.MemoryID, path)
		switch skill.Status {
		case learning.SkillStatusStale:
			if skill.LatestMemoryID != "" {
				fmt.Fprintf(&b, "  a newer version of the memory exists: %s\n", skill.LatestMemoryID)
			}
			if skill.ExpectedSlug != "" {
				fmt.Fprintf(&b, "  skills sync moves this memory to %s from %s\n",
					filepath.Join(".agents", "skills", skill.ExpectedSlug), filepath.Dir(path))
			}
			fmt.Fprintf(&b, "  run: %s\n", memorySkillsSyncCommand(projectPath))
		case learning.SkillStatusSuperseded:
			fmt.Fprintf(&b, "  superseded by %s\n", skill.SupersededBy)
			if skill.ReplacementCandidateID != "" {
				fmt.Fprintf(&b, "  run: %s\n", memorySkillsSyncCommand(projectPath))
			}
		case learning.SkillStatusRetired:
			if skill.RetiredReason != "" {
				fmt.Fprintf(&b, "  retired: %s; remove %s\n", skill.RetiredReason, filepath.Dir(path))
			} else {
				fmt.Fprintf(&b, "  retired; remove %s\n", filepath.Dir(path))
			}
		case learning.SkillStatusMissing:
			b.WriteString("  not in this machine's memory store\n")
		}
	}
	_, err = io.WriteString(cmd.OutOrStdout(), b.String())
	return err
}

func runMemorySkillsSync(cmd *cobra.Command, args []string) error {
	projectPath, err := memorySkillsProjectPath()
	if err != nil {
		return err
	}
	preview, previewErr := learning.SyncSkills(memoryStore(), projectPath, learning.SkillSyncOptions{
		DryRun: true,
		Keep:   memoryOpts.keep,
	})
	if previewErr != nil && len(preview.Skills) == 0 {
		return previewErr
	}
	if memoryOpts.dryRun {
		if err := writeMemorySkillsSyncResult(cmd.OutOrStdout(), projectPath, preview); err != nil {
			return err
		}
		return previewErr
	}
	if !memoryOpts.yes && memorySkillsSyncHasChanges(preview) {
		if err := confirmMemorySkillsSync(cmd.ErrOrStderr(), projectPath, preview); err != nil {
			return err
		}
		replanned, replannedErr := learning.SyncSkills(memoryStore(), projectPath, learning.SkillSyncOptions{
			DryRun: true,
			Keep:   memoryOpts.keep,
		})
		if !reflect.DeepEqual(preview, replanned) || errorText(previewErr) != errorText(replannedErr) {
			return errors.New("memory skill plan changed after confirmation; no changes were applied; review a new --dry-run plan and retry")
		}
		preview, previewErr = replanned, replannedErr
	}
	if !memorySkillsSyncHasChanges(preview) {
		preview.DryRun = false
		if err := writeMemorySkillsSyncResult(cmd.OutOrStdout(), projectPath, preview); err != nil {
			return err
		}
		return previewErr
	}
	result, syncErr := learning.SyncSkills(memoryStore(), projectPath, learning.SkillSyncOptions{
		Keep: memoryOpts.keep,
	})
	if err := writeMemorySkillsSyncResult(cmd.OutOrStdout(), projectPath, result); err != nil {
		return err
	}
	return syncErr
}

func writeMemorySkillsSyncResult(out io.Writer, projectPath string, result learning.SkillSyncResult) error {
	if memoryOpts.jsonOutput {
		return json.NewEncoder(out).Encode(result)
	}
	var b strings.Builder
	if len(result.Skills) == 0 {
		fmt.Fprintf(&b, "No Beacon memory skills installed in %s\n", projectPath)
	}
	for _, action := range result.Skills {
		path := action.Path
		if rel, err := filepath.Rel(projectPath, path); err == nil {
			path = rel
		}
		verb := action.Action
		if result.DryRun {
			switch action.Action {
			case learning.SkillSyncActionRewrite:
				verb = "would_rewrite"
			case learning.SkillSyncActionInstallExpected:
				verb = "would_install_expected_slug"
			case learning.SkillSyncActionReplace:
				verb = "would_replace"
			case learning.SkillSyncActionRemoveOld:
				verb = "would_remove_old"
			case learning.SkillSyncActionRemoveRetired:
				verb = "would_remove_retired"
			}
		}
		fmt.Fprintf(&b, "%s\t%s\t%s", verb, action.MemoryID, path)
		if action.ReplacementMemoryID != "" {
			fmt.Fprintf(&b, "\t%s", action.ReplacementMemoryID)
		}
		if action.ReplacementPath != "" {
			replacementPath := action.ReplacementPath
			if rel, err := filepath.Rel(projectPath, replacementPath); err == nil {
				replacementPath = rel
			}
			fmt.Fprintf(&b, "\t%s", replacementPath)
		}
		if action.DirectoryKept {
			b.WriteString("\tdirectory kept (other files remain)")
		}
		if action.SymlinkKept {
			b.WriteString("\tkept (skill directory is a symlink)")
		}
		if action.Error != "" {
			fmt.Fprintf(&b, "\t%s", action.Error)
		}
		b.WriteByte('\n')
	}
	_, err := io.WriteString(out, b.String())
	return err
}

func memorySkillsSyncHasChanges(result learning.SkillSyncResult) bool {
	for _, action := range result.Skills {
		if action.Error != "" && !action.WriteValidated {
			continue
		}
		switch action.Action {
		case learning.SkillSyncActionRewrite, learning.SkillSyncActionInstallExpected,
			learning.SkillSyncActionReplace, learning.SkillSyncActionRemoveOld,
			learning.SkillSyncActionRemoveRetired:
			return true
		}
	}
	return false
}

func errorText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// memorySkillsProjectPath is the operator-selected project for preview, install, and sync.
// An explicit --project is used as given. Otherwise the working directory is resolved like
// other local project commands; a path recorded in trace or memory data is never a write
// destination. Preview keeps install's main-branch home-directory warning because it names
// install's destination; install and sync enforce the same guard before writing.
func memorySkillsProjectPath() (string, error) {
	if strings.TrimSpace(memoryOpts.projectPath) != "" {
		abs, err := filepath.Abs(memoryOpts.projectPath)
		if err != nil {
			return "", err
		}
		return filepath.Clean(abs), nil
	}
	project, err := learning.ResolveProject("")
	if err != nil {
		return "", err
	}
	if home, homeErr := memoryHomeDir(); homeErr == nil && learning.IsUserWideDir(project.Path, home) {
		return "", fmt.Errorf("the current project %s is your home directory or above it, so its skill would be read by every project under it; pass --project with the repository", project.Path)
	}
	return project.Path, nil
}

// memorySkillsListProjectPath resolves the read-only list destination without install and
// sync's home-directory refusal, preserving list's main-branch behavior.
func memorySkillsListProjectPath() (string, error) {
	if strings.TrimSpace(memoryOpts.projectPath) != "" {
		abs, err := filepath.Abs(memoryOpts.projectPath)
		if err != nil {
			return "", err
		}
		return filepath.Clean(abs), nil
	}
	project, err := learning.ResolveProject("")
	if err != nil {
		return "", err
	}
	return project.Path, nil
}

// memorySkillsSyncCommand names the project and memory store the list read, so it updates
// exactly the files whose stale or superseded status was reported.
func memorySkillsSyncCommand(projectPath string) string {
	args := []string{"beacon", "memory", "skills", "sync", "--project", projectPath}
	if !memoryUserMode() {
		args = append(args, "--system")
	}
	if strings.TrimSpace(memoryOpts.logPath) != "" {
		args = append(args, "--log-path", memoryOpts.logPath)
	}
	return shellCommand(args...)
}

// selectedEvaluationInputs picks the traces to evaluate. Each trace is scoped to its
// own repository through ProjectForTrace unless --project pins one. Without --trace,
// traces that are a single event with no session, such as OTLP metric samples, are
// skipped: they carry nothing to learn from and would otherwise crowd out sessions
// because each fresh sample sorts to the top.
func selectedEvaluationInputs() ([]learning.EvaluationInput, error) {
	logPath := memoryLogPath()
	// The evaluator bounds its projection after sampling the actual head and tail.
	if memoryOpts.traceID != "" {
		show, ok, err := dashboard.ShowTrace(logPath, memoryOpts.traceID, dashboard.TraceQuery{EventQuery: dashboard.EventQuery{NoLimit: true}})
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, fmt.Errorf("trace not found: %s", memoryOpts.traceID)
		}
		project, err := learning.ProjectForTrace(memoryOpts.projectPath, show.Trace)
		if err != nil {
			return nil, err
		}
		return []learning.EvaluationInput{{Project: project, Trace: show}}, nil
	}
	query := dashboard.TraceQuery{
		EventQuery: dashboard.EventQuery{
			Q:       memoryOpts.query,
			Harness: memoryOpts.harness,
		},
		Limit: memoryOpts.limit,
		Page:  memoryOpts.page,
	}
	var err error
	if query.Since, err = parseMemoryTime("since", memoryOpts.since); err != nil {
		return nil, err
	}
	if query.Until, err = parseMemoryTime("until", memoryOpts.until); err != nil {
		return nil, err
	}
	traces, err := dashboard.ReadTraceList(logPath, query)
	if err != nil {
		return nil, err
	}
	inputs := make([]learning.EvaluationInput, 0, len(traces.Traces))
	for _, summary := range traces.Traces {
		if strings.HasPrefix(summary.ID, "event:") {
			continue
		}
		show, ok, err := dashboard.ShowTrace(logPath, summary.ID, dashboard.TraceQuery{EventQuery: dashboard.EventQuery{NoLimit: true}})
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		project, err := learning.ProjectForTrace(memoryOpts.projectPath, show.Trace)
		if err != nil {
			return nil, err
		}
		inputs = append(inputs, learning.EvaluationInput{Project: project, Trace: show})
	}
	return inputs, nil
}

func memoryQuery() (learning.Query, error) {
	project, err := learning.ResolveProject(memoryOpts.projectPath)
	if err != nil {
		return learning.Query{}, err
	}
	return learning.Query{
		ProjectID: project.ID,
		Q:         memoryOpts.query,
		Limit:     memoryOpts.limit,
		Page:      memoryOpts.page,
	}, nil
}

func memoryCandidateQuery() (learning.Query, error) {
	query, err := memoryQuery()
	if err != nil {
		return learning.Query{}, err
	}
	query.State = memoryOpts.state
	query.Kind = memoryOpts.kind
	return query, nil
}

func printCandidate(cmd *cobra.Command, candidate asymptoteobserve.LearningCandidateV1) {
	fmt.Fprintf(cmd.OutOrStdout(), "%s\t%s\t%s\n", candidate.ID, candidate.State, candidate.Kind)
	fmt.Fprintln(cmd.OutOrStdout(), candidate.Title)
	fmt.Fprintln(cmd.OutOrStdout())
	fmt.Fprintln(cmd.OutOrStdout(), candidate.Body)
}

func memoryStore() *learning.Store {
	return learning.Open(learning.PathForRuntimeLog(memoryLogPath()))
}

func memoryLogPath() string {
	runtimeLog := lifecycle.ResolveRuntimeLog(memoryUserMode(), memoryOpts.logPath)
	return runtimeLog.EffectiveLogPath
}

func memoryUserMode() bool {
	return flagsUserMode(memoryOpts.userMode, memoryOpts.systemMode)
}

func parseMemoryTime(name, value string) (time.Time, error) {
	if strings.TrimSpace(value) == "" {
		return time.Time{}, nil
	}
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return time.Time{}, fmt.Errorf("%s must be RFC3339: %w", name, err)
	}
	return parsed, nil
}

// evaluatorOptions picks the provider from --evaluator, then BEACON_EVALUATOR,
// then Jev, and resolves that provider's settings.
func evaluatorOptions() (learning.EvaluatorOptions, error) {
	provider := learning.NormalizeProvider(asymptoteobserve.FirstNonEmpty(memoryOpts.evaluator, os.Getenv("BEACON_EVALUATOR")))
	switch provider {
	case learning.ProviderJev:
		return jevEvaluatorOptions(), nil
	case learning.ProviderSubQ:
		return subqEvaluatorOptions(), nil
	}
	_, _, err := learning.ProviderDefaults(provider)
	return learning.EvaluatorOptions{}, err
}

func evaluatorDisplayName(provider string) string {
	if learning.NormalizeProvider(provider) == learning.ProviderSubQ {
		return "SubQ"
	}
	return "Jev"
}

// subqEvaluatorOptions resolves each SubQ setting from its flag, then the
// environment, then the built-in default, the same way as the Jev settings.
func subqEvaluatorOptions() learning.EvaluatorOptions {
	return learning.EvaluatorOptions{
		Provider:     learning.ProviderSubQ,
		Endpoint:     asymptoteobserve.FirstNonEmpty(memoryOpts.subqEndpoint, os.Getenv("BEACON_SUBQ_ENDPOINT"), learning.DefaultSubQEndpoint),
		APIKey:       asymptoteobserve.FirstNonEmpty(memoryOpts.subqAPIKey, os.Getenv("SUBQ_API_KEY"), os.Getenv("BEACON_SUBQ_API_KEY")),
		Model:        asymptoteobserve.FirstNonEmpty(memoryOpts.subqModel, os.Getenv("BEACON_SUBQ_MODEL"), learning.DefaultSubQModel),
		CostPerTrace: memoryOpts.costPerTrace,
		Timeout:      memoryOpts.timeout,
	}
}

// jevEvaluatorOptions resolves each Jev setting from its flag, then the environment,
// then the built-in default. The flags must not carry the defaults themselves, or the
// environment variables documented for them would never be consulted.
func jevEvaluatorOptions() learning.EvaluatorOptions {
	return learning.EvaluatorOptions{
		Provider:     learning.ProviderJev,
		Endpoint:     asymptoteobserve.FirstNonEmpty(memoryOpts.jevEndpoint, os.Getenv("BEACON_JEV_ENDPOINT"), learning.DefaultJevEndpoint),
		APIKey:       asymptoteobserve.FirstNonEmpty(memoryOpts.jevAPIKey, os.Getenv("TYPESAFE_API_KEY"), os.Getenv("BEACON_JEV_API_KEY")),
		Model:        asymptoteobserve.FirstNonEmpty(memoryOpts.jevModel, os.Getenv("BEACON_JEV_MODEL"), learning.DefaultJevModel),
		CostPerTrace: memoryOpts.costPerTrace,
		Timeout:      memoryOpts.timeout,
	}
}

// confirmMemoryApproval shows the memory exactly as it will be stored and asks a person to
// approve it. Without a terminal, or in CI, approval needs --yes.
func confirmMemoryApproval(errOut io.Writer, memory asymptoteobserve.LearningMemoryV1) error {
	if !memoryIsTTY() || isCIEnvironment() {
		return errors.New("only a person approves memory; pass --yes once a person has read and approved it, or run this on a terminal to confirm")
	}
	fmt.Fprintf(errOut, "Memory to approve for %s:\n\n", asymptoteobserve.FirstNonEmpty(memory.Project.Path, memory.Project.ID))
	if memory.PreviousVersionID != "" {
		fmt.Fprintf(errOut, "  Replaces:      %s (as version %d)\n", memory.PreviousVersionID, memory.Version)
	}
	fmt.Fprintf(errOut, "  Title:         %s\n", memory.Title)
	fmt.Fprintf(errOut, "  Kind:          %s\n", memory.Kind)
	if memory.Applicability != "" {
		fmt.Fprintf(errOut, "  Applicability: %s\n", memory.Applicability)
	}
	if len(memory.Tags) > 0 {
		fmt.Fprintf(errOut, "  Tags:          %s\n", strings.Join(memory.Tags, ", "))
	}
	fmt.Fprintf(errOut, "\n%s\n\n", strings.TrimSpace(memory.Body))
	// Evidence summaries are stored with the memory and written into its skill, so they are
	// part of what is approved.
	if len(memory.Evidence) > 0 {
		fmt.Fprintln(errOut, "Evidence:")
		for _, item := range memory.Evidence {
			fmt.Fprintf(errOut, "  %s  %s\n", item.TraceID, item.Summary)
		}
		fmt.Fprintln(errOut)
	}
	fmt.Fprint(errOut, "Every later agent in this project can read this memory. Approve it? [y/N] ")
	if !confirmNo(memoryStdin) {
		return errors.New("not approved")
	}
	return nil
}

// confirmMemorySkillInstall names the file about to be written and asks a person to confirm.
// Without a terminal, or in CI, installing needs --yes.
func confirmMemorySkillInstall(errOut io.Writer, memory asymptoteobserve.LearningMemoryV1, path, content string) error {
	if !memoryIsTTY() || isCIEnvironment() {
		return errors.New("installing a skill changes what every agent in the project loads; pass --yes once a person has approved it, or run this on a terminal to confirm")
	}
	fmt.Fprintf(errOut, "%s\n", strings.TrimRight(content, "\n"))
	fmt.Fprintf(errOut, "\nEvery skill-capable agent working under %s will load this skill.\n", filepath.Dir(filepath.Dir(filepath.Dir(filepath.Dir(path)))))
	fmt.Fprintf(errOut, "Install %q to %s? [y/N] ", memory.Title, path)
	if !confirmNo(memoryStdin) {
		return errors.New("not installed")
	}
	return nil
}

// confirmMemorySkillsSync shows every planned write and removal, then asks once. The plan
// was produced by a dry run, so declining or failing the terminal check changes nothing.
func confirmMemorySkillsSync(errOut io.Writer, projectPath string, plan learning.SkillSyncResult) error {
	if !memoryIsTTY() || isCIEnvironment() {
		return errors.New("syncing skills changes what agents in the project load; pass --yes once a person has approved the planned writes and removals, or run --dry-run first")
	}
	fmt.Fprintln(errOut, "Planned memory skill changes:")
	if err := writeMemorySkillsSyncResult(errOut, projectPath, plan); err != nil {
		return err
	}
	fmt.Fprint(errOut, "Apply these changes? [y/N] ")
	if !confirmNo(memoryStdin) {
		return errors.New("not synchronized")
	}
	return nil
}
