// Package contextbrief summarizes local repository activity for a SessionStart brief.
package contextbrief

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/dashboard"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

const MaxBytes = 1200

type sessionKey struct{ harness, id string }

type lastCommand struct {
	order asymptoteobserve.OrderKey
	text  string
	exit  *int
}

type session struct {
	latest asymptoteobserve.OrderKey
	at     time.Time
	prompt asymptoteobserve.FirstPrompt
	cmd    *lastCommand
	denied bool
}

// Preview reads runtime reports in one pass. Repository membership and local provenance are
// checked before grouping so a matching session ID elsewhere cannot contribute content.
func Preview(logPath, directory string, since time.Time) (string, error) {
	repo, err := repositoryRoot(directory)
	if err != nil {
		return "", err
	}
	if repo == "" {
		return "", fmt.Errorf("not inside a Git working tree: %s", directory)
	}
	bySession := make(map[sessionKey]*session)
	inRepo := make(map[string]bool)
	var current *session
	var harness string
	var position int64
	err = dashboard.StreamReports(logPath, func(event asymptoteobserve.Event) error {
		if event.Origin != asymptoteobserve.OriginLocal || event.Session == nil || event.Session.ID == "" || asymptoteobserve.IsBeaconOnlyAction(event.Event.Action) {
			return nil
		}
		at, err := asymptoteobserve.ParseTimestamp(event.Timestamp)
		if err != nil || at.IsZero() || at.Before(since) {
			return nil
		}
		cwd := event.Session.WorkingDirectory
		belongs, seen := inRepo[cwd]
		if !seen {
			belongs = belongsToRepository(cwd, repo)
			inRepo[cwd] = belongs
		}
		if !belongs {
			return nil
		}
		name := asymptoteobserve.EventHarness(&event)
		if name == "" {
			return nil
		}
		position++
		key := sessionKey{name, event.Session.ID}
		s := bySession[key]
		if s == nil {
			s = &session{}
			bySession[key] = s
		}
		s.observe(event, at, asymptoteobserve.OrderKey{Time: asymptoteobserve.OrderTime(at), Sequence: event.Sequence, Position: position})
		if current == nil || s.latest.Compare(current.latest) > 0 {
			current, harness = s, name
		}
		return nil
	})
	if err != nil || current == nil {
		return "", err
	}
	return current.render(harness), nil
}

func (s *session) observe(event asymptoteobserve.Event, at time.Time, order asymptoteobserve.OrderKey) {
	if s.at.IsZero() || order.Compare(s.latest) > 0 {
		s.at, s.latest = at, order
	}
	s.prompt.Observe(event)
	if event.Event.Action == "approval.denied" {
		s.denied = true
	}
	switch event.Event.Action {
	case "command.executed", "tool.completed", "tool.failed":
		if c := event.Command; c != nil && c.Command != "" && (s.cmd == nil || order.Compare(s.cmd.order) > 0) {
			s.cmd = &lastCommand{order: order, text: c.Command, exit: c.ExitCode}
		}
	}
}

func (s *session) render(harness string) string {
	var out strings.Builder
	// Only carry fields that appear in the brief through the redactor. Never copy tool output,
	// raw fields, approval reasons, or an imported summary into this surface.
	event := asymptoteobserve.Event{Prompt: &asymptoteobserve.PromptInfo{Text: s.prompt.Text}}
	if s.cmd != nil && s.cmd.exit != nil && *s.cmd.exit != 0 {
		event.Command = &asymptoteobserve.CommandInfo{Command: s.cmd.text}
	}
	clean := asymptoteobserve.SanitizeEvent(event, 32*1024)
	harness = excerpt(asymptoteobserve.CleanString(asymptoteobserve.HarnessDisplayName(harness), 48, true), 48)
	fmt.Fprintf(&out, "[beacon] Last session here: %s (%s)\n", harness, s.at.UTC().Format("2006-01-02 15:04 UTC"))
	if text := excerpt(clean.Prompt.Text, 300); text != "" {
		fmt.Fprintf(&out, "Asked: %s\n", strconv.QuoteToGraphic(text))
	}
	if clean.Command != nil {
		fmt.Fprintf(&out, "Last recorded command failed (exit %d): %s\n", *s.cmd.exit, strconv.QuoteToGraphic(excerpt(clean.Command.Command, 180)))
	}
	if s.denied {
		out.WriteString("An approval was denied in that session.\n")
	}
	// A hard final check also protects the cap when format or field budgets change.
	if out.Len() > MaxBytes {
		return ""
	}
	return out.String()
}

func excerpt(text string, limit int) string {
	line := strings.Join(strings.FieldsFunc(text, func(r rune) bool {
		return unicode.IsSpace(r) || !unicode.IsGraphic(r)
	}), " ")
	if len(line) <= limit {
		return line
	}
	end := limit - len("…")
	for !utf8.RuneStart(line[end]) {
		end--
	}
	return strings.TrimSpace(line[:end]) + "…"
}

func belongsToRepository(directory, repo string) bool {
	if !filepath.IsAbs(directory) {
		return false
	}
	root, err := repositoryRoot(directory)
	return err == nil && root == repo
}

// repositoryRoot uses the checkout's local path, not its remote URL. A different clone or a
// nested checkout is a different scope. EvalSymlinks keeps a linked directory from escaping it.
func repositoryRoot(directory string) (string, error) {
	absolute, err := filepath.Abs(directory)
	if err != nil {
		return "", err
	}
	resolved, err := filepath.EvalSymlinks(absolute)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return "", err
	}
	if !info.IsDir() {
		return "", fmt.Errorf("not a directory: %s", directory)
	}
	for dir := resolved; ; dir = filepath.Dir(dir) {
		if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
			return dir, nil
		} else if !errors.Is(err, fs.ErrNotExist) {
			return "", err
		}
		if filepath.Dir(dir) == dir {
			return "", nil
		}
	}
}
