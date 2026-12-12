package cmd

import (
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/blame"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/dashboard"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/lifecycle"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/gitlink"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

var blameOpts struct {
	dir        string
	logPath    string
	jsonOutput bool
	rev        string
	show       int
}

var blameCmd = &cobra.Command{
	Use:   "blame <file>[:<line>[-<line>]]",
	Short: "Show the agent session and prompt behind each line of a file",
	Long: `Show, for each line of a file, the git commit that wrote it and -- on top of ` + "`git blame`" + ` --
the agent session that produced it and the prompt it was answering.

The session comes from the commit's Beacon note (` + gitlink.NotesRef + `, written by ` + "`beacon git link`" + `):
the note names every session linked to the commit, and blame singles out the one whose recorded
write touched this file, preferring, when several did, the one whose diff added the line's own text.
The prompt is the turn that write belonged to, read from the local runtime log.

    beacon blame internal/tokens/cost.go:120-128
    beacon blame README.md --show 42

A line's whole file is blamed when no range is given. --show <line> prints the full prompt, the
agent's reply and the commands it ran in that turn. Nothing here touches the network; a session's
share URL is printed from the note, never fetched.`,
	Args:         cobra.ExactArgs(1),
	SilenceUsage: true,
	RunE:         runBlame,
}

func runBlame(cmd *cobra.Command, args []string) error {
	ctx := cmd.Context()
	file, start, end, err := parseBlameTarget(args[0])
	if err != nil {
		return err
	}
	if blameOpts.show > 0 {
		start, end = blameOpts.show, blameOpts.show
	}
	repo, err := gitlink.OpenRepo(ctx, gitlink.Git{Dir: blameOpts.dir})
	if err != nil {
		return err
	}
	gitAllowShareHosts()
	logPath := lifecycle.ResolveRuntimeLog(true, blameOpts.logPath).EffectiveLogPath
	result, err := blame.Blame(ctx, repo, blame.Options{
		File:    file,
		Dir:     blameOpts.dir,
		Start:   start,
		End:     end,
		Rev:     blameOpts.rev,
		LogPath: logPath,
	})
	if err != nil {
		return err
	}
	out := cmd.OutOrStdout()
	if blameOpts.show > 0 {
		return showBlameTurn(out, logPath, result)
	}
	if blameOpts.jsonOutput {
		return writeIndentedJSON(out, result)
	}
	printBlame(out, result)
	return nil
}

// blameLineSpec matches a trailing :<line> or :<line>-<line>. It is anchored and digit-only, so a
// Windows drive path (C:\...) or a colon in a directory name is never mistaken for a line spec.
var blameLineSpec = regexp.MustCompile(`^(\d+)(?:-(\d+))?$`)

// parseBlameTarget splits "<file>[:<line>[-<line>]]" into the file and the 1-based line range.
func parseBlameTarget(arg string) (file string, start, end int, err error) {
	file = arg
	if i := strings.LastIndex(arg, ":"); i >= 0 {
		if m := blameLineSpec.FindStringSubmatch(arg[i+1:]); m != nil {
			file = arg[:i]
			start, _ = strconv.Atoi(m[1])
			if m[2] != "" {
				end, _ = strconv.Atoi(m[2])
			} else {
				end = start
			}
			if start == 0 {
				return "", 0, 0, fmt.Errorf("line numbers start at 1")
			}
			if end < start {
				return "", 0, 0, fmt.Errorf("line range %d-%d ends before it starts", start, end)
			}
		}
	}
	if strings.TrimSpace(file) == "" {
		return "", 0, 0, fmt.Errorf("no file given")
	}
	return file, start, end, nil
}

// printBlame renders the compact table: one row per line, each with its commit, date, and the
// session and prompt behind it.
func printBlame(out io.Writer, result blame.Result) {
	var prev *blame.Attribution
	for _, line := range result.Lines {
		if line.Uncommitted {
			prev = nil
			fmt.Fprintf(out, "%-12s  %-10s  %s\n", "-", "-", "(uncommitted)")
			continue
		}
		date := ""
		if !line.Committed.IsZero() {
			date = line.Committed.Local().Format("2006-01-02")
		}
		switch {
		case line.Session != nil:
			att := line.Session
			if blameSameTurn(att, prev) {
				fmt.Fprintf(out, "%-12s  %-10s  %s  %s\n", line.ShortCommit, date, att.Harness, "(same session)")
			} else {
				fmt.Fprintf(out, "%-12s  %-10s  %s\n", line.ShortCommit, date, blameSessionColumn(att))
			}
			prev = att
		case len(line.Linked) > 0:
			prev = nil
			fmt.Fprintf(out, "%-12s  %-10s  %s\n", line.ShortCommit, date, blameLinkedColumn(line.Linked))
		default:
			prev = nil
			fmt.Fprintf(out, "%-12s  %-10s  %s\n", line.ShortCommit, date, "(no agent session linked)")
		}
	}
}

// blameSameTurn reports whether this line's attribution is the same session and turn as the line
// just printed, so the row can read "(same session)" rather than repeat the prompt. The turn is the
// prompt id when the runtime stamps one, and otherwise the prompt text, so two different turns of a
// runtime that stamps no id are never collapsed into one. A line whose prompt is unknown never
// collapses; a teammate's link (not in the local log) collapses by session, as there is no prompt.
func blameSameTurn(att, prev *blame.Attribution) bool {
	if prev == nil || att.Key() != prev.Key() {
		return false
	}
	if !att.InLog {
		return true
	}
	if att.Prompt == "" {
		return false
	}
	if att.PromptID != "" || prev.PromptID != "" {
		return att.PromptID == prev.PromptID
	}
	return att.Prompt == prev.Prompt
}

// blameSessionColumn is the harness, prompt and share URL for a chosen session.
func blameSessionColumn(att *blame.Attribution) string {
	var b strings.Builder
	b.WriteString(att.Harness)
	if !att.InLog {
		b.WriteString("  ")
		b.WriteString(att.SessionID)
		b.WriteString("  (not in local log)")
	} else if att.Prompt != "" {
		b.WriteString(`  "`)
		b.WriteString(truncatePrompt(att.Prompt, 60))
		b.WriteString(`"`)
	} else {
		b.WriteString("  (no prompt recorded)")
	}
	if att.URL != "" {
		b.WriteString("   \u2192 ")
		b.WriteString(att.URL)
	}
	return b.String()
}

// blameLinkedColumn lists a commit's linked sessions when blame cannot single one out.
func blameLinkedColumn(links []gitlink.Link) string {
	parts := make([]string, 0, len(links))
	for _, l := range links {
		part := l.Harness + "/" + l.SessionID
		if l.URL != "" {
			part += " \u2192 " + l.URL
		}
		parts = append(parts, part)
	}
	return "linked: " + strings.Join(parts, ", ")
}

// truncatePrompt returns the prompt's first non-blank line, whitespace collapsed, cut to max runes
// with an ellipsis.
func truncatePrompt(text string, max int) string {
	first := ""
	for _, line := range strings.Split(text, "\n") {
		if strings.TrimSpace(line) != "" {
			first = line
			break
		}
	}
	first = strings.Join(strings.Fields(first), " ")
	runes := []rune(first)
	if len(runes) > max {
		return strings.TrimSpace(string(runes[:max-1])) + "\u2026"
	}
	return first
}

// showBlameTurn prints the full turn behind one line: its commit, the prompt, and -- from the local
// trace, scoped to that turn -- the agent's reply and the commands it ran.
func showBlameTurn(out io.Writer, logPath string, result blame.Result) error {
	if len(result.Lines) == 0 {
		fmt.Fprintln(out, "No such line.")
		return nil
	}
	line := result.Lines[0]
	if line.Uncommitted {
		fmt.Fprintf(out, "line %d is not committed yet.\n", line.Line)
		return nil
	}
	fmt.Fprintf(out, "line %d  %s", line.Line, line.ShortCommit)
	if !line.Committed.IsZero() {
		fmt.Fprintf(out, "  %s", line.Committed.Local().Format("2006-01-02"))
	}
	if line.Subject != "" {
		fmt.Fprintf(out, "  %s", strings.Join(strings.Fields(line.Subject), " "))
	}
	fmt.Fprintln(out)
	att := line.Session
	if att == nil {
		if len(line.Linked) > 0 {
			fmt.Fprintln(out, blameLinkedColumn(line.Linked))
		} else {
			fmt.Fprintln(out, "(no agent session linked)")
		}
		return nil
	}
	fmt.Fprintf(out, "%s/%s", att.Harness, att.SessionID)
	if att.URL != "" {
		fmt.Fprintf(out, "  \u2192 %s", att.URL)
	}
	fmt.Fprintln(out)
	if !att.InLog {
		fmt.Fprintln(out, "The session is not in the local runtime log (a teammate's link); only the link above is known.")
		return nil
	}
	if att.Prompt != "" {
		fmt.Fprintln(out, "\nprompt:")
		fmt.Fprintln(out, indentTraceText(att.Prompt))
	}
	return printBlameTurnEvents(out, logPath, att.Harness, att.SessionID, att.PromptID)
}

// printBlameTurnEvents prints the agent's replies and commands for one turn, read from the local log
// exactly as the dashboard projects it. It reads the turn from the session itself, across every
// trace the session's events project to (dashboard.ShowSessionTurn), so a session captured over OTLP
// -- whose events carry a provider trace id, not the session-stamped one -- still shows its reply and
// commands. When the turn id is unknown (a runtime whose events carry no prompt.id), it points at the
// whole-session view rather than guess.
func printBlameTurnEvents(out io.Writer, logPath, harness, session, turn string) error {
	if turn == "" {
		fmt.Fprintf(out, "\nThe turn is not identified in the log; see `beacon endpoint traces show %s` for the whole session.\n", asymptoteobserve.SessionTraceID(harness, session))
		return nil
	}
	// ShowSessionTurn reads the whole log (NoLimit): the reply of a turn that comes late in a long
	// session sits past the dashboard's 2000-event cap, and that late turn is exactly what --show is
	// asked about.
	events, ok, err := dashboard.ShowSessionTurn(logPath, harness, session, turn)
	if err != nil {
		return err
	}
	if !ok {
		fmt.Fprintln(out, "\nThe session's events could not be read from the log.")
		return nil
	}
	printed := false
	for _, event := range events {
		// The prompt is already shown above under "prompt:"; the turn listing is the reply and the
		// actions taken for it.
		if event.Type == "user_message" {
			continue
		}
		if !printed {
			fmt.Fprintln(out, "\nturn:")
			printed = true
		}
		title := traceFirstNonEmpty(event.Title, event.Summary)
		fmt.Fprintf(out, "#%d\t%s\t%s\n", event.Number, event.Type, strings.Join(strings.Fields(title), " "))
		if event.Content != nil && event.Content.Text != "" {
			fmt.Fprintln(out, indentTraceText(event.Content.Text))
		}
		if event.Command != nil && event.Command.Command != "" {
			fmt.Fprintln(out, indentTraceText(blameCommandLine(event.Command)))
		}
	}
	if !printed {
		fmt.Fprintln(out, "\nThe turn recorded no reply or command.")
	}
	return nil
}

// blameCommandLine is a command with its exit code when the runtime reported a non-zero one.
func blameCommandLine(command *dashboard.TraceCommandV1) string {
	line := command.Command
	if command.ExitCode != nil && *command.ExitCode != 0 {
		line += fmt.Sprintf("  (exit %d)", *command.ExitCode)
	}
	return line
}

func init() {
	rootCmd.AddCommand(blameCmd)
	f := blameCmd.Flags()
	f.StringVarP(&blameOpts.dir, "cwd", "C", "", "Repository to operate on (default the current directory)")
	f.StringVar(&blameOpts.logPath, "log-path", "", "Runtime JSONL log to read sessions from (default the local runtime log)")
	f.BoolVar(&blameOpts.jsonOutput, "json", false, "Print the result as JSON")
	f.StringVar(&blameOpts.rev, "rev", "", "Blame the file as of a revision, rather than the working tree")
	f.IntVar(&blameOpts.show, "show", 0, "Print the full prompt, reply and commands for the turn behind this line")
}
