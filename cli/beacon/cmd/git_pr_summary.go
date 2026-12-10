package cmd

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/spf13/cobra"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/writer"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/gitlink"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/handoff"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/threatrules"
)

const gitPRSummarySchema = "beacon.git.pr-summary/v1"

const (
	gitPRSummaryMaxBytes   = 65_000
	gitPRSummaryTitleRunes = 80
)

type gitPRSummaryOptions struct {
	format      string
	logPath     string
	noCost      bool
	prompts     string
	fullPrompts bool
}

var gitPRSummaryOpts gitPRSummaryOptions

var gitPRSummaryCmd = &cobra.Command{
	Use:   "pr-summary [<base>..<head>]",
	Short: "Build a pull request summary from linked agent sessions",
	Long: `Build a pull request summary from the agent sessions linked to a range's commits.

Without a range, the range starts at the merge base of HEAD and the default branch. Output is
assembled locally from git notes and the runtime log; no session is uploaded and no LLM is used.`,
	Args:         cobra.MaximumNArgs(1),
	SilenceUsage: true,
	RunE:         runGitPRSummary,
}

type gitPRSummaryReport struct {
	Schema               string                `json:"schema"`
	Range                gitPRSummaryRange     `json:"range"`
	NoCost               bool                  `json:"no_cost"`
	Sessions             []gitPRSummarySession `json:"sessions"`
	VerificationCommands []gitPRSummaryCommand `json:"verification_commands"`
	Files                []gitPRSummaryFile    `json:"files"`
}

type gitPRSummaryRange struct {
	Base       string `json:"base"`
	Head       string `json:"head"`
	Expression string `json:"expression"`
	Commits    int    `json:"commits"`
}

type gitPRSummarySession struct {
	ID                   string                `json:"id"`
	Harness              string                `json:"harness"`
	Agent                string                `json:"agent"`
	Found                bool                  `json:"found"`
	Title                string                `json:"title"`
	Commits              []string              `json:"commits"`
	CommitCount          int                   `json:"commit_count"`
	Prompts              []string              `json:"prompts"`
	VerificationCommands []gitPRSummaryCommand `json:"verification_commands"`
	Files                []string              `json:"files"`
	SharedURL            string                `json:"shared_url"`
	CostUSD              *float64              `json:"cost_usd"`
	CostSource           string                `json:"cost_source"`
	Tokens               *int64                `json:"tokens"`
	UnpricedTokens       int64                 `json:"unpriced_tokens"`
}

type gitPRSummaryCommand struct {
	SessionID string `json:"session_id"`
	Harness   string `json:"harness"`
	Command   string `json:"command"`
	ExitCode  *int   `json:"exit_code"`
	Status    string `json:"status"`
}

type gitPRSummaryFile struct {
	Path   string   `json:"path"`
	Agents []string `json:"agents"`
}

type gitPRSummaryCommit struct {
	SHA        string
	AuthorTime time.Time
	Links      []gitlink.Link
}

func runGitPRSummary(cmd *cobra.Command, args []string) error {
	format := strings.ToLower(strings.TrimSpace(gitPRSummaryOpts.format))
	if format != "markdown" && format != "json" {
		return fmt.Errorf("invalid --format %q: use markdown or json", gitPRSummaryOpts.format)
	}
	prompts := strings.ToLower(strings.TrimSpace(gitPRSummaryOpts.prompts))
	if prompts != "first" && prompts != "all" {
		return fmt.Errorf("invalid --prompts %q: use first or all", gitPRSummaryOpts.prompts)
	}
	repo, err := gitRepo(cmd.Context())
	if err != nil {
		return err
	}
	base, head, expression, err := resolveGitPRSummaryRange(cmd.Context(), repo, args)
	if err != nil {
		return err
	}
	commits, err := gitPRSummaryCommits(cmd.Context(), repo.Git, base, head)
	if err != nil {
		return err
	}
	report := gitPRSummaryReport{
		Schema:               gitPRSummarySchema,
		Sessions:             []gitPRSummarySession{},
		VerificationCommands: []gitPRSummaryCommand{},
		Files:                []gitPRSummaryFile{},
		Range: gitPRSummaryRange{
			Base: base, Head: head, Expression: expression, Commits: len(commits),
		},
		NoCost: gitPRSummaryOpts.noCost,
	}
	if err := populateGitPRSummary(cmd, repo, commits, prompts, &report); err != nil {
		return err
	}
	if format == "json" {
		return writeIndentedJSON(cmd.OutOrStdout(), report)
	}
	renderGitPRSummaryMarkdown(cmd.OutOrStdout(), report)
	return nil
}

func resolveGitPRSummaryRange(ctx context.Context, repo gitlink.Repo, args []string) (base, head, expression string, err error) {
	if len(args) == 1 {
		value := strings.TrimSpace(args[0])
		if strings.Contains(value, "...") || strings.Count(value, "..") != 1 {
			return "", "", "", fmt.Errorf("invalid range %q: use <base>..<head>", value)
		}
		baseName, headName, _ := strings.Cut(value, "..")
		if baseName == "" || headName == "" {
			return "", "", "", fmt.Errorf("invalid range %q: both base and head are required", value)
		}
		base, err = repo.Git.Run(ctx, nil, "rev-parse", "--verify", baseName+"^{commit}")
		if err != nil {
			return "", "", "", err
		}
		head, err = repo.Git.Run(ctx, nil, "rev-parse", "--verify", headName+"^{commit}")
		if err != nil {
			return "", "", "", err
		}
		return base, head, baseName + ".." + headName, nil
	}
	head, err = repo.Git.Run(ctx, nil, "rev-parse", "--verify", "HEAD^{commit}")
	if err != nil {
		return "", "", "", err
	}
	defaultRef, err := gitPRSummaryDefaultBranch(ctx, repo)
	if err != nil {
		return "", "", "", err
	}
	base, err = repo.Git.Run(ctx, nil, "merge-base", defaultRef, head)
	if err != nil {
		return "", "", "", fmt.Errorf("find merge base with default branch %s: %w", defaultRef, err)
	}
	return base, head, base + ".." + head, nil
}

func gitPRSummaryDefaultBranch(ctx context.Context, repo gitlink.Repo) (string, error) {
	remote := defaultRemote(ctx, repo)
	remoteHead := "refs/remotes/" + remote + "/HEAD"
	if ref, err := repo.Git.Run(ctx, nil, "symbolic-ref", "--quiet", "--short", remoteHead); err == nil && ref != "" {
		return ref, nil
	}
	var candidates []string
	if configured, err := repo.Git.Run(ctx, nil, "config", "--get", "init.defaultBranch"); err == nil && configured != "" {
		candidates = append(candidates, configured)
	}
	candidates = append(candidates, "main", "master")
	seen := map[string]bool{}
	for _, branch := range candidates {
		if seen[branch] {
			continue
		}
		seen[branch] = true
		for _, ref := range []string{"refs/remotes/" + remote + "/" + branch, "refs/heads/" + branch} {
			if _, err := repo.Git.Run(ctx, nil, "rev-parse", "--verify", "--quiet", ref+"^{commit}"); err == nil {
				return ref, nil
			}
		}
	}
	return "", fmt.Errorf("cannot determine the default branch: set %s or keep a local main/master branch", remoteHead)
}

func gitPRSummaryCommits(ctx context.Context, g gitlink.Git, base, head string) ([]gitPRSummaryCommit, error) {
	out, err := g.Run(ctx, nil, "rev-list", "--reverse", base+".."+head)
	if err != nil {
		return nil, err
	}
	gitAllowShareHosts()
	trackingRefs, err := gitlink.TrackingRefs(ctx, g)
	if err != nil {
		return nil, err
	}
	var commits []gitPRSummaryCommit
	for _, sha := range strings.Fields(out) {
		meta, err := g.RunRaw(ctx, "show", "-s", "--format=%H%x00%at", sha)
		if err != nil {
			return nil, err
		}
		parts := strings.SplitN(strings.TrimSpace(string(meta)), "\x00", 2)
		if len(parts) != 2 {
			return nil, fmt.Errorf("read commit metadata for %s", sha)
		}
		seconds, err := parseUnixSeconds(parts[1])
		if err != nil {
			return nil, fmt.Errorf("read author time for %s: %w", sha, err)
		}
		note, err := gitlink.ReadNote(ctx, g, sha)
		if err != nil {
			return nil, err
		}
		remoteNotes, err := gitlink.ReadFetchedNotesFromRefs(ctx, g, sha, trackingRefs)
		if err != nil {
			return nil, err
		}
		links := gitlink.ParseNote(strings.Join(append([]string{note}, remoteNotes...), "\n"))
		commits = append(commits, gitPRSummaryCommit{SHA: parts[0], AuthorTime: time.Unix(seconds, 0).UTC(), Links: links})
	}
	return commits, nil
}

func parseUnixSeconds(value string) (int64, error) {
	var seconds int64
	_, err := fmt.Sscan(strings.TrimSpace(value), &seconds)
	return seconds, err
}

func populateGitPRSummary(cmd *cobra.Command, repo gitlink.Repo, commits []gitPRSummaryCommit, promptMode string, report *gitPRSummaryReport) error {
	byKey := map[string]*gitPRSummarySession{}
	var links []gitlink.Link
	for _, commit := range commits {
		for _, link := range commit.Links {
			key := link.Key()
			session := byKey[key]
			if session == nil {
				session = &gitPRSummarySession{
					ID: link.SessionID, Harness: link.Harness, Agent: handoff.RuntimeLabel(link.Harness),
					Commits: []string{}, Prompts: []string{}, VerificationCommands: []gitPRSummaryCommand{}, Files: []string{},
				}
				byKey[key] = session
				report.Sessions = append(report.Sessions, *session)
				links = append(links, link)
			}
			if link.URL != "" && session.SharedURL == "" {
				session.SharedURL = link.URL
			}
			session.Commits = append(session.Commits, commit.SHA)
		}
	}
	// report.Sessions contains values so rebuild it after the indexed sessions are populated.
	report.Sessions = report.Sessions[:0]
	logPath := gitRuntimeLogPath(gitPRSummaryOpts.logPath)
	for _, link := range links {
		summary := byKey[link.Key()]
		events, found, err := exactGitPRSummaryLogSession(logPath, link)
		if err != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "warning: session %s/%s is unavailable: %v\n", link.Harness, link.SessionID, err)
		}
		summary.Found = found
		if found {
			populateGitPRSummarySession(repo, summary, events, promptMode, gitPRSummaryOpts.fullPrompts)
		}
		summary.CommitCount = len(summary.Commits)
		report.VerificationCommands = append(report.VerificationCommands, summary.VerificationCommands...)
		report.Sessions = append(report.Sessions, *summary)
	}
	if !gitPRSummaryOpts.noCost && len(links) > 0 {
		if err := addGitPRSummaryCost(cmd, repo, commits, report); err != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "warning: token usage is unavailable: %v\n", err)
		}
	}
	report.Files = gitPRSummaryFiles(report.Sessions)
	return nil
}

func exactGitPRSummaryLogSession(logPath string, link gitlink.Link) ([]schema.Event, bool, error) {
	_, events, found, err := handoff.LogSession(logPath, link.SessionID, link.Harness)
	if err != nil || !found {
		return nil, false, err
	}
	wantHarness := canonicalGitPRSummaryHarness(link.Harness)
	exact := make([]schema.Event, 0, len(events))
	for _, event := range events {
		if event.Session == nil || event.Session.ID != link.SessionID || canonicalGitPRSummaryHarness(event.Harness.Name) != wantHarness {
			continue
		}
		exact = append(exact, event)
	}
	if len(exact) == 0 {
		return nil, false, nil
	}
	return exact, true, nil
}

func canonicalGitPRSummaryHarness(name string) string {
	name = asymptoteobserve.NormalizeHarnessName(strings.TrimSpace(name))
	if harness, err := handoff.ParseHarness(name); err == nil {
		return harness
	}
	return name
}

func populateGitPRSummarySession(repo gitlink.Repo, summary *gitPRSummarySession, events []schema.Event, promptMode string, fullPrompts bool) {
	seenFiles := map[string]bool{}
	home, _ := os.UserHomeDir()
	for _, raw := range events {
		event := writer.SanitizeEvent(raw, writer.MaxLineBytes)
		workingDirectory := ""
		if event.Session != nil {
			workingDirectory = event.Session.WorkingDirectory
		}
		displayEvent := asymptoteobserve.ScrubEventPaths(event, workingDirectory, home)
		if displayEvent.Prompt != nil && strings.TrimSpace(displayEvent.Prompt.Text) != "" {
			prompt := strings.TrimSpace(displayEvent.Prompt.Text)
			if !fullPrompts {
				prompt = oneLinePrompt(prompt)
			}
			if summary.Title == "" {
				summary.Title = oneLinePrompt(prompt)
			}
			if promptMode == "all" || len(summary.Prompts) == 0 {
				summary.Prompts = append(summary.Prompts, prompt)
			}
		}
		if displayEvent.Event.Action == "command.executed" && displayEvent.Command != nil && isVerificationCommand(displayEvent.Command.Command) {
			status := "unknown"
			if displayEvent.Command.ExitCode != nil {
				if *displayEvent.Command.ExitCode == 0 {
					status = "passed"
				} else {
					status = "failed"
				}
			}
			summary.VerificationCommands = append(summary.VerificationCommands, gitPRSummaryCommand{
				SessionID: summary.ID, Harness: summary.Harness, Command: displayEvent.Command.Command,
				ExitCode: displayEvent.Command.ExitCode, Status: status,
			})
		}
		if !gitPRSummaryWriteAction(event.Event.Action) || event.File == nil {
			continue
		}
		path := gitPRSummaryFilePath(repo, event.File.Path, event.Session)
		if path != "" && !seenFiles[path] {
			seenFiles[path] = true
			summary.Files = append(summary.Files, path)
		}
	}
	sort.Strings(summary.Files)
}

func oneLinePrompt(value string) string { return strings.Join(strings.Fields(value), " ") }

func gitPRSummaryWriteAction(action string) bool {
	switch action {
	case "file.created", "file.modified", "file.deleted", "file.edited":
		return true
	default:
		return false
	}
}

func gitPRSummaryFilePath(repo gitlink.Repo, value string, session *schema.SessionInfo) string {
	cwd := ""
	if session != nil {
		cwd = session.WorkingDirectory
	}
	if strings.HasPrefix(value, "file:") {
		if rel, ok := repo.RelPath(value, cwd); ok {
			return rel
		}
		return ""
	}
	value = strings.ReplaceAll(value, "\\", string(filepath.Separator))
	// Old events can lack a working directory. Only those records use the historical repo-root
	// fallback; otherwise RelPath resolves relative to the directory where the session ran.
	if !filepath.IsAbs(value) && !windowsAbsPath(value) && cwd == "" {
		rel := filepath.ToSlash(filepath.Clean(strings.ReplaceAll(value, "\\", string(filepath.Separator))))
		if rel == "." || rel == ".." || strings.HasPrefix(rel, "../") || rel == ".git" || strings.HasPrefix(rel, ".git/") {
			return ""
		}
		return rel
	}
	if rel, ok := repo.RelPath(value, cwd); ok {
		return rel
	}
	return ""
}

func windowsAbsPath(value string) bool {
	return len(value) >= 3 && ((value[0] >= 'A' && value[0] <= 'Z') || (value[0] >= 'a' && value[0] <= 'z')) && value[1] == ':' && (value[2] == '\\' || value[2] == '/')
}

func isVerificationCommand(line string) bool {
	commands, incomplete := threatrules.ParsedCommandLine(line)
	if incomplete && len(commands) == 0 {
		return false
	}
	for _, command := range commands {
		words := parsedCommandWords(command)
		switch command.Name {
		case "go":
			if firstWordIn(words, "test", "build", "vet") {
				return true
			}
		case "npm", "pnpm", "yarn", "bun":
			if firstWordIn(words, "test", "check", "lint", "build") || (len(words) >= 2 && words[0] == "run" && wordIn(words[1], "test", "check", "lint", "build")) {
				return true
			}
		case "pytest":
			return true
		case "python", "python3", "py":
			if len(words) >= 2 && words[0] == "-m" && words[1] == "pytest" {
				return true
			}
		case "cargo":
			if firstWordIn(words, "test", "build", "check", "clippy") {
				return true
			}
		case "make", "gmake":
			if firstWordIn(words, "test", "check", "lint", "build", "vet") {
				return true
			}
		case "mvn", "mvnw", "gradle", "gradlew":
			if firstWordIn(words, "test", "verify", "check", "build", "package") {
				return true
			}
		case "cmake":
			if firstWordIn(words, "--build") {
				return true
			}
		}
	}
	return false
}

func parsedCommandWords(command asymptoteobserve.ParsedCommand) []string {
	if len(command.Argv) == 0 {
		return nil
	}
	for i, value := range command.Argv {
		if filepath.Base(strings.ReplaceAll(value, "\\", "/")) == command.Name {
			return command.Argv[i+1:]
		}
	}
	return command.Argv[1:]
}

func firstWordIn(words []string, values ...string) bool {
	return len(words) > 0 && wordIn(words[0], values...)
}

func wordIn(word string, values ...string) bool {
	for _, value := range values {
		if word == value {
			return true
		}
	}
	return false
}

func addGitPRSummaryCost(cmd *cobra.Command, repo gitlink.Repo, commits []gitPRSummaryCommit, report *gitPRSummaryReport) error {
	if len(commits) == 0 || len(report.Sessions) == 0 {
		return nil
	}
	var links []gitlink.Link
	for _, session := range report.Sessions {
		links = append(links, gitlink.Link{Harness: session.Harness, SessionID: session.ID})
	}
	earliest, latest := commits[0].AuthorTime, commits[0].AuthorTime
	for _, commit := range commits[1:] {
		if commit.AuthorTime.Before(earliest) {
			earliest = commit.AuthorTime
		}
		if commit.AuthorTime.After(latest) {
			latest = commit.AuthorTime
		}
	}
	since := earliest.Add(-gitlink.DefaultMaxLookback)
	until := latest
	usageLog, err := readGitUsage(cmd.Context(), gitRuntimeLogPath(gitPRSummaryOpts.logPath), links, since, until)
	if err != nil {
		return err
	}
	usageLog.pricer = gitUsagePricer(cmd.ErrOrStderr())
	boundaries, err := gitlink.ReadSessionLinks(cmd.Context(), repo.Git, since)
	if err != nil {
		return err
	}
	// ReadSessionLinks deliberately considers local notes only. The report also reads fetched
	// notes, so add every in-range linked commit as a boundary: otherwise two fetched links for a
	// locally retained session would each receive an overlapping 24-hour window.
	for _, commit := range commits {
		for _, link := range commit.Links {
			boundaries[link.Key()] = append(boundaries[link.Key()], commit.AuthorTime)
		}
	}
	byKey := map[string]*gitPRSummarySession{}
	for i := range report.Sessions {
		byKey[report.Sessions[i].Harness+"/"+report.Sessions[i].ID] = &report.Sessions[i]
	}
	seenWindows := map[string]bool{}
	for _, commit := range commits {
		for _, link := range commit.Links {
			summary := byKey[link.Key()]
			if summary == nil {
				continue
			}
			windowStart, windowEnd := gitlink.CostWindow(commit.AuthorTime, link, boundaries, 0)
			windowKey := link.Key() + "\x00" + windowStart.Format(time.RFC3339Nano) + "\x00" + windowEnd.Format(time.RFC3339Nano)
			if seenWindows[windowKey] {
				continue
			}
			seenWindows[windowKey] = true
			usage := usageLog.usageForLink(link, windowStart, windowEnd)
			total := gitlink.AttributionUsage{
				CostUSD: summary.CostUSD, CostSource: summary.CostSource, Tokens: summary.Tokens,
				UnpricedTokens: summary.UnpricedTokens, HasUsage: summary.Tokens != nil,
			}
			addAttributionUsage(&total, usage)
			summary.CostUSD, summary.CostSource, summary.Tokens = total.CostUSD, total.CostSource, total.Tokens
			summary.UnpricedTokens = total.UnpricedTokens
		}
	}
	return nil
}

func gitPRSummaryFiles(sessions []gitPRSummarySession) []gitPRSummaryFile {
	byPath := map[string]map[string]bool{}
	for _, session := range sessions {
		for _, path := range session.Files {
			if byPath[path] == nil {
				byPath[path] = map[string]bool{}
			}
			byPath[path][session.Harness] = true
		}
	}
	paths := make([]string, 0, len(byPath))
	for path := range byPath {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	files := make([]gitPRSummaryFile, 0, len(paths))
	for _, path := range paths {
		var agents []string
		for agent := range byPath[path] {
			agents = append(agents, agent)
		}
		sort.Strings(agents)
		files = append(files, gitPRSummaryFile{Path: path, Agents: agents})
	}
	return files
}

func renderGitPRSummaryMarkdown(out io.Writer, report gitPRSummaryReport) {
	var rendered strings.Builder
	renderGitPRSummaryMarkdownBody(&rendered, report)
	text := rendered.String()
	if len(text) > gitPRSummaryMaxBytes {
		note := "\n\n_Summary truncated to fit GitHub's comment and pull request body limit._\n"
		text = truncateUTF8Bytes(text, gitPRSummaryMaxBytes-len(note)) + note
	}
	_, _ = io.WriteString(out, text)
}

func renderGitPRSummaryMarkdownBody(out io.Writer, report gitPRSummaryReport) {
	fmt.Fprintln(out, "## Agent sessions")
	fmt.Fprintln(out)
	if report.NoCost {
		fmt.Fprintln(out, "| Session | Agent | Commits | Shared |")
		fmt.Fprintln(out, "|---|---|---|---|")
	} else {
		fmt.Fprintln(out, "| Session | Agent | Commits | Cost | Shared |")
		fmt.Fprintln(out, "|---|---|---|---|---|")
	}
	for _, session := range report.Sessions {
		title := session.Title
		if title == "" {
			title = session.ID
		}
		title = `"` + truncateRunes(title, gitPRSummaryTitleRunes) + `"`
		shared := "—"
		if session.SharedURL != "" {
			shared = "[link](" + markdownURL(session.SharedURL) + ")"
		}
		if report.NoCost {
			fmt.Fprintf(out, "| %s | %s | %d | %s |\n", markdownTableCell(title), markdownTableCell(session.Agent), session.CommitCount, shared)
		} else {
			fmt.Fprintf(out, "| %s | %s | %d | %s | %s |\n", markdownTableCell(title), markdownTableCell(session.Agent), session.CommitCount, formatGitPRSummaryCost(session), shared)
		}
	}
	if len(report.Sessions) == 0 {
		columns := 4
		if report.NoCost {
			columns = 3
		}
		fmt.Fprintf(out, "| _No linked sessions in this range_ |%s\n", strings.Repeat(" — |", columns))
	}
	fmt.Fprintln(out)
	fmt.Fprintln(out, "### What was asked")
	printed := false
	for _, session := range report.Sessions {
		for _, prompt := range session.Prompts {
			printed = true
			if strings.Contains(prompt, "\n") {
				fmt.Fprintln(out, "-")
				for _, line := range strings.Split(prompt, "\n") {
					fmt.Fprintf(out, "  > %s\n", markdownText(line))
				}
			} else {
				fmt.Fprintf(out, "- %s\n", markdownText(prompt))
			}
		}
	}
	if !printed {
		fmt.Fprintln(out, "- —")
	}
	fmt.Fprintln(out)
	fmt.Fprintln(out, "### Commands the agents ran to verify")
	groups := groupGitPRSummaryCommands(report.VerificationCommands)
	if len(groups) == 0 {
		fmt.Fprintln(out, "- —")
	}
	for _, group := range groups {
		fmt.Fprintf(out, "- %s %s\n", markdownCodeSpan(oneLinePrompt(group.command)), strings.Join(group.statuses, " then "))
	}
	fmt.Fprintln(out)
	fmt.Fprintln(out, "### Files changed by agents")
	if len(report.Files) == 0 {
		fmt.Fprintln(out, "- —")
	} else {
		files := make([]string, 0, len(report.Files))
		for _, file := range report.Files {
			files = append(files, fmt.Sprintf("%s (%s)", markdownCodeSpan(oneLinePrompt(file.Path)), strings.Join(file.Agents, ", ")))
		}
		fmt.Fprintf(out, "- %s\n", strings.Join(files, ", "))
	}
}

func formatGitPRSummaryCost(session gitPRSummarySession) string {
	if session.CostUSD == nil {
		return "—"
	}
	prefix := ""
	if session.CostSource != "reported" {
		prefix = "≈"
	}
	return fmt.Sprintf("%s$%.2f", prefix, *session.CostUSD)
}

type gitPRSummaryCommandGroup struct {
	command  string
	statuses []string
}

func groupGitPRSummaryCommands(commands []gitPRSummaryCommand) []gitPRSummaryCommandGroup {
	var groups []gitPRSummaryCommandGroup
	index := map[string]int{}
	for _, command := range commands {
		i, ok := index[command.Command]
		if !ok {
			i = len(groups)
			index[command.Command] = i
			groups = append(groups, gitPRSummaryCommandGroup{command: command.Command})
		}
		status := "—"
		switch command.Status {
		case "passed":
			status = "✅"
		case "failed":
			status = "❌"
		}
		groups[i].statuses = append(groups[i].statuses, status)
	}
	return groups
}

func markdownTableCell(value string) string {
	return markdownText(oneLinePrompt(value))
}

func markdownText(value string) string {
	if !utf8.ValidString(value) {
		value = strings.ToValidUTF8(value, "�")
	}
	var escaped strings.Builder
	for _, r := range value {
		switch r {
		case '@':
			escaped.WriteString("@\u200b")
		case '&':
			escaped.WriteString("&amp;")
		case '<':
			escaped.WriteString("&lt;")
		case '>':
			escaped.WriteString("&gt;")
		case '\\', '`', '*', '_', '[', ']', '(', ')', '|', '!', '#':
			escaped.WriteByte('\\')
			escaped.WriteRune(r)
		default:
			escaped.WriteRune(r)
		}
	}
	return escaped.String()
}

func markdownURL(value string) string {
	value = strings.ReplaceAll(value, "(", "%28")
	return strings.ReplaceAll(value, ")", "%29")
}

func truncateUTF8Bytes(value string, limit int) string {
	if len(value) <= limit {
		return value
	}
	value = value[:limit]
	for !utf8.ValidString(value) {
		value = value[:len(value)-1]
	}
	return value
}

func markdownCodeSpan(value string) string {
	if !utf8.ValidString(value) {
		value = strings.ToValidUTF8(value, "�")
	}
	longest, run := 0, 0
	for _, r := range value {
		if r == '`' {
			run++
			if run > longest {
				longest = run
			}
		} else {
			run = 0
		}
	}
	fence := strings.Repeat("`", longest+1)
	if strings.HasPrefix(value, "`") || strings.HasSuffix(value, "`") {
		value = " " + value + " "
	}
	return fence + value + fence
}

func init() {
	gitCmd.AddCommand(gitPRSummaryCmd)
	flags := gitPRSummaryCmd.Flags()
	flags.StringVarP(&gitOpts.dir, "cwd", "C", "", "Repository to operate on (default the current directory)")
	flags.StringVar(&gitPRSummaryOpts.logPath, "log-path", "", "Runtime JSONL log to read sessions from (default the local runtime log)")
	flags.StringVar(&gitPRSummaryOpts.format, "format", "markdown", "Output format: markdown or json")
	flags.BoolVar(&gitPRSummaryOpts.noCost, "no-cost", false, "Omit session cost and token attribution")
	flags.StringVar(&gitPRSummaryOpts.prompts, "prompts", "first", "Prompts to include: first or all")
	flags.BoolVar(&gitPRSummaryOpts.fullPrompts, "full-prompts", false, "Keep prompt line breaks instead of shortening each prompt to one line")
}
