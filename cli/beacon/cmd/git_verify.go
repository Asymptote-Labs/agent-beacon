package cmd

import (
	"context"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode"

	"github.com/spf13/cobra"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/dashboard"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/gitlink"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

const gitVerifySchema = "beacon.git.verify/v1"

type gitVerifyOptions struct {
	strict  string
	logPath string
}

var gitVerifyOpts gitVerifyOptions

var gitVerifyCmd = &cobra.Command{
	Use:   "verify [<range>]",
	Short: "Check whether linked agent sessions tested their changes after the last edit",
	Long: `Check whether linked agent sessions tested their changes after the last edit.

Without a range, Beacon checks the upstream branch through HEAD, or the merge base of the
repository's default branch through HEAD when the branch has no upstream. Beacon reports recorded
tests only; it never runs a test. Commits with no linked agent session are not judged.`,
	Args:         cobra.MaximumNArgs(1),
	SilenceUsage: true,
	RunE:         runGitVerify,
}

type gitVerifyReport struct {
	Schema  string            `json:"schema"`
	Range   string            `json:"range"`
	Commits []gitVerifyCommit `json:"commits"`
	Summary gitVerifySummary  `json:"summary"`
}

type gitVerifySummary struct {
	Passed     int `json:"passed"`
	Failed     int `json:"failed"`
	Unverified int `json:"unverified"`
	NotJudged  int `json:"not_judged"`
}

type gitVerifyCommit struct {
	SHA      string             `json:"sha"`
	Subject  string             `json:"subject"`
	Status   string             `json:"status"`
	Sessions []gitVerifySession `json:"sessions"`
}

type gitVerifySession struct {
	Harness       string               `json:"harness"`
	ID            string               `json:"id"`
	Status        string               `json:"status"`
	Reason        string               `json:"reason"`
	LastWriteAt   *time.Time           `json:"last_write_at"`
	FallbackWrite bool                 `json:"fallback_write"`
	Test          *gitlink.TestCommand `json:"test"`
}

func runGitVerify(cmd *cobra.Command, args []string) error {
	strict := strings.ToLower(strings.TrimSpace(gitVerifyOpts.strict))
	if strict != "" && strict != "false" && strict != "true" && strict != "fail" && strict != "unverified" {
		return fmt.Errorf("invalid --strict value %q: use --strict (or --strict=true) for failures; --strict=unverified requires =", safeLine(gitVerifyOpts.strict))
	}
	ctx := cmd.Context()
	repo, err := gitRepo(ctx)
	if err != nil {
		return err
	}
	repo.Git = repo.Git.WithExtraEnv("LC_ALL=C", "LANG=C")
	expression, err := resolveGitVerifyRange(ctx, repo, args)
	if err != nil {
		return err
	}
	report, err := buildGitVerifyReport(ctx, repo, expression, gitRuntimeLogPath(gitVerifyOpts.logPath))
	if err != nil {
		return err
	}
	if gitOpts.jsonOutput {
		if err := writeIndentedJSON(cmd.OutOrStdout(), report); err != nil {
			return err
		}
	} else {
		printGitVerify(cmd.OutOrStdout(), report)
	}
	if gitVerifyStrictFails(report, strict) {
		cmd.SilenceErrors = true
		return &exitStatusError{code: 1}
	}
	return nil
}

func resolveGitVerifyRange(ctx context.Context, repo gitlink.Repo, args []string) (string, error) {
	if len(args) == 1 {
		expression := strings.TrimSpace(args[0])
		if expression == "" {
			return "", fmt.Errorf("range must not be empty")
		}
		if strings.HasSuffix(expression, "^!") {
			revision := strings.TrimSuffix(expression, "^!")
			if revision != "" {
				if _, err := repo.Git.Run(ctx, nil, "rev-parse", "--verify", "--end-of-options", revision+"^{commit}"); err == nil {
					return expression, nil
				}
			}
			return "", fmt.Errorf("resolve range %q: not a commit", safeLine(expression))
		}
		if !strings.Contains(expression, "..") {
			return "", gitVerifySingleRevisionError(expression)
		}
		if isGitVerifyDotRange(ctx, repo, expression) {
			return expression, nil
		}
		return "", gitVerifySingleRevisionError(expression)
	}
	if _, err := repo.Git.Run(ctx, nil, "rev-parse", "--verify", "@{upstream}^{commit}"); err == nil {
		return "@{upstream}..HEAD", nil
	}
	head, err := repo.Git.Run(ctx, nil, "rev-parse", "--verify", "HEAD^{commit}")
	if err != nil {
		return "", err
	}
	defaultRef, err := gitPRSummaryDefaultBranch(ctx, repo)
	if err != nil {
		return "", err
	}
	base, err := repo.Git.Run(ctx, nil, "merge-base", defaultRef, head)
	if err != nil {
		return "", fmt.Errorf("find merge base with default branch %s: %w", safeLine(defaultRef), err)
	}
	return base + ".." + head, nil
}

// isGitVerifyDotRange tries separators from right to left because revision-search syntax may itself
// contain dots. A separator counts only when Git resolves each side as exactly one commit; an empty
// side has Git's usual HEAD meaning.
func isGitVerifyDotRange(ctx context.Context, repo gitlink.Repo, expression string) bool {
	for end := len(expression); end >= 2; {
		index := strings.LastIndex(expression[:end], "..")
		if index < 0 {
			return false
		}
		separatorLen := 2
		if index+2 < len(expression) && expression[index+2] == '.' {
			separatorLen = 3
		}
		left, right := expression[:index], expression[index+separatorLen:]
		if left == "" {
			left = "HEAD"
		}
		if right == "" {
			right = "HEAD"
		}
		_, leftErr := repo.Git.Run(ctx, nil, "rev-parse", "--verify", "--end-of-options", left+"^{commit}")
		_, rightErr := repo.Git.Run(ctx, nil, "rev-parse", "--verify", "--end-of-options", right+"^{commit}")
		if leftErr == nil && rightErr == nil {
			return true
		}
		end = index + 1
	}
	return false
}

func gitVerifySingleRevisionError(expression string) error {
	return fmt.Errorf("range %q is a single revision; use <base>..<rev> (for example, HEAD^..HEAD)", safeLine(expression))
}

func buildGitVerifyReport(ctx context.Context, repo gitlink.Repo, expression, logPath string) (gitVerifyReport, error) {
	report := gitVerifyReport{Schema: gitVerifySchema, Range: expression, Commits: []gitVerifyCommit{}}
	out, err := repo.Git.Run(ctx, nil, "rev-list", "--reverse", "--end-of-options", expression, "--")
	if err != nil {
		return report, err
	}
	return buildGitVerifyCommits(ctx, repo, strings.Fields(out), logPath, report)
}

func buildGitVerifyCommits(ctx context.Context, repo gitlink.Repo, shas []string, logPath string, report gitVerifyReport) (gitVerifyReport, error) {
	customValues, _ := repo.Git.Run(ctx, nil, "config", "--local", "--get-all", "beacon.testCommands")
	custom := gitlink.ParseTestCommandGlobs(strings.Split(customValues, "\n"))
	trackingRefs, err := gitlink.TrackingRefs(ctx, repo.Git)
	if err != nil {
		return report, err
	}
	type preparedCommit struct {
		commit  gitlink.Commit
		changed []string
		links   []gitlink.Link
	}
	prepared := make([]preparedCommit, 0, len(shas))
	var allLinks []gitlink.Link
	for _, sha := range shas {
		if err := ctx.Err(); err != nil {
			return report, err
		}
		commit, err := gitlink.ResolveCommit(ctx, repo.Git, sha)
		if err != nil {
			return report, err
		}
		changed, err := gitlink.ChangedFiles(ctx, repo.Git, commit)
		if err != nil {
			return report, err
		}
		note, err := gitlink.ReadNote(ctx, repo.Git, sha)
		if err != nil {
			return report, err
		}
		remoteNotes, err := gitlink.ReadFetchedNotesFromRefs(ctx, repo.Git, sha, trackingRefs)
		if err != nil {
			return report, err
		}
		links := gitlink.ParseNote(strings.Join(append([]string{note}, remoteNotes...), "\n"))
		prepared = append(prepared, preparedCommit{commit: commit, changed: changed, links: links})
		allLinks = append(allLinks, links...)
	}
	sessions := readExactGitVerifySessions(ctx, logPath, allLinks)
	for _, preparedCommit := range prepared {
		if err := ctx.Err(); err != nil {
			return report, err
		}
		commit, changed, links := preparedCommit.commit, preparedCommit.changed, preparedCommit.links
		item := gitVerifyCommit{SHA: commit.SHA, Subject: safeLine(commit.Subject), Status: "not_judged", Sessions: []gitVerifySession{}}
		for _, link := range links {
			read := sessions[gitVerifySessionKey(link)]
			verification := gitlink.SessionVerification{Status: gitlink.VerifyUnverified, Reason: "linked session is not in the local runtime log"}
			if read.err != nil {
				verification.Reason = "linked session could not be read"
			} else if read.found {
				// Committer time is the observable boundary of this commit object. Author time can
				// predate an amend or cherry-pick, so using it would discard work that the commit
				// legitimately contains; events after the committer timestamp belong to later work.
				verification = gitlink.VerifySession(repo, read.events, changed, custom, commit.CommitTime)
			}
			item.Sessions = append(item.Sessions, gitVerifySessionFrom(link, verification))
		}
		item.Status = aggregateGitVerifyStatus(item.Sessions)
		switch item.Status {
		case gitlink.VerifyPass:
			report.Summary.Passed++
		case gitlink.VerifyFail:
			report.Summary.Failed++
		case gitlink.VerifyUnverified:
			report.Summary.Unverified++
		default:
			report.Summary.NotJudged++
		}
		report.Commits = append(report.Commits, item)
	}
	return report, nil
}

type gitVerifySessionRead struct {
	events []schema.Event
	found  bool
	err    error
}

var gitVerifyStreamReports = dashboard.StreamReports

func gitVerifySessionKey(link gitlink.Link) [2]string {
	return [2]string{canonicalGitPRSummaryHarness(link.Harness), link.SessionID}
}

// readExactGitVerifySessions makes one pass through the runtime log and its archives for all exact
// linked (harness, session id) pairs. StreamReports is the shared runtime-log reader used by the
// dashboard; VerifySession applies the same cross-capture phase merge as LogSession after first
// bounding the reports by the commit's time.
func readExactGitVerifySessions(ctx context.Context, logPath string, links []gitlink.Link) map[[2]string]gitVerifySessionRead {
	reads := make(map[[2]string]gitVerifySessionRead)
	reports := make(map[[2]string][]schema.Event)
	for _, link := range links {
		reads[gitVerifySessionKey(link)] = gitVerifySessionRead{}
	}
	if len(reads) == 0 {
		return reads
	}
	err := gitVerifyStreamReports(logPath, func(event schema.Event) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if event.Session == nil {
			return nil
		}
		key := [2]string{canonicalGitPRSummaryHarness(asymptoteobserve.EventHarness(&event)), event.Session.ID}
		if _, wanted := reads[key]; wanted {
			reports[key] = append(reports[key], event)
		}
		return nil
	})
	if err != nil {
		for key := range reads {
			reads[key] = gitVerifySessionRead{err: err}
		}
		return reads
	}
	for key, sessionReports := range reports {
		reads[key] = gitVerifySessionRead{events: sessionReports, found: len(sessionReports) > 0}
	}
	return reads
}

func gitVerifySessionFrom(link gitlink.Link, verification gitlink.SessionVerification) gitVerifySession {
	item := gitVerifySession{
		Harness: link.Harness, ID: link.SessionID, Status: verification.Status,
		Reason: verification.Reason, FallbackWrite: verification.FallbackWrite, Test: verification.Test,
	}
	if !verification.LastWriteAt.IsZero() {
		at := verification.LastWriteAt
		item.LastWriteAt = &at
	}
	return item
}

func aggregateGitVerifyStatus(sessions []gitVerifySession) string {
	if len(sessions) == 0 {
		return "not_judged"
	}
	status := gitlink.VerifyPass
	for _, session := range sessions {
		if session.Status == gitlink.VerifyFail {
			return gitlink.VerifyFail
		}
		if session.Status == gitlink.VerifyUnverified {
			status = gitlink.VerifyUnverified
		}
	}
	return status
}

func printGitVerify(out io.Writer, report gitVerifyReport) {
	judged := 0
	for _, commit := range report.Commits {
		if commit.Status == "not_judged" {
			continue
		}
		judged++
		for i, session := range commit.Sessions {
			prefix := "  "
			if i == 0 {
				prefix = gitVerifySymbol(commit.Status) + " " + shortSHA(commit.SHA) + "  " + commit.Subject + "  "
			}
			fmt.Fprintf(out, "%s%s: %s\n", prefix, safeLine(session.Harness), gitVerifyReason(session))
		}
	}
	if judged == 0 {
		fmt.Fprintf(out, "no linked agent commits in %s\n", safeLine(report.Range))
		return
	}
	fmt.Fprintf(out, "%d passed, %d failed, %d unverified, %d not judged\n",
		report.Summary.Passed, report.Summary.Failed, report.Summary.Unverified, report.Summary.NotJudged)
}

func gitVerifyReason(session gitVerifySession) string {
	reason := safeLine(session.Reason)
	if session.FallbackWrite {
		reason += " (using the session's last pathless write)"
	}
	if session.Test != nil {
		command := safeLine(strings.Join(session.Test.Words, " "))
		if session.Test.ExitCode != nil {
			reason += fmt.Sprintf(" (%s exit %d)", command, *session.Test.ExitCode)
		} else {
			reason += " (" + command + ")"
		}
	}
	return reason
}

func gitVerifySymbol(status string) string {
	switch status {
	case gitlink.VerifyPass:
		return "✓"
	case gitlink.VerifyFail:
		return "✗"
	default:
		return "!"
	}
}

func gitVerifyStrictFails(report gitVerifyReport, strict string) bool {
	strict = strings.ToLower(strings.TrimSpace(strict))
	if strict == "true" {
		strict = "fail"
	}
	if strict == "" || strict == "false" {
		return false
	}
	for _, commit := range report.Commits {
		if commit.Status == gitlink.VerifyFail || strict == "unverified" && commit.Status == gitlink.VerifyUnverified {
			return true
		}
	}
	return false
}

func safeLine(value string) string {
	value = strings.ToValidUTF8(value, "")
	value = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, value)
	return strings.Join(strings.Fields(value), " ")
}

func init() {
	gitCmd.AddCommand(gitVerifyCmd)
	gitVerifyCmd.Flags().StringVarP(&gitOpts.dir, "cwd", "C", "", "Repository to operate on (default the current directory)")
	gitVerifyCmd.Flags().StringVar(&gitVerifyOpts.logPath, "log-path", "", "Runtime JSONL log to read sessions from (default the local runtime log)")
	gitVerifyCmd.Flags().BoolVar(&gitOpts.jsonOutput, "json", false, "Print the stable beacon.git.verify/v1 JSON schema")
	gitVerifyCmd.Flags().StringVar(&gitVerifyOpts.strict, "strict", "", "Exit 1 for failed tests; use --strict=unverified to include unverified changes")
	gitVerifyCmd.Flags().Lookup("strict").NoOptDefVal = "fail"
}
