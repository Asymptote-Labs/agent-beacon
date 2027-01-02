// Package contextbrief summarizes local repository activity for a SessionStart brief.
package contextbrief

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/dashboard"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/learning"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/sessionbrief"
)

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
	repo, err := sessionbrief.Repository(directory)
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
		// A newly opened session with no recorded work must not hide the previous one.
		if (s.prompt.Text != "" || s.cmd != nil || s.denied) && (current == nil || s.latest.Compare(current.latest) > 0) {
			current, harness = s, name
		}
		return nil
	})
	if err != nil || current == nil {
		return "", err
	}
	memories, err := checkoutMemories(learning.Open(learning.PathForRuntimeLog(logPath)), repo)
	if err != nil {
		return "", fmt.Errorf("read approved project memory: %w", err)
	}
	return current.render(harness, memories), nil
}

func checkoutMemories(store *learning.Store, repo string) ([]asymptoteobserve.LearningMemoryV1, error) {
	project, err := learning.ResolveProject(repo)
	if err != nil || project.ID == "" {
		return nil, err
	}
	memories, err := store.ListMemories(learning.Query{ProjectID: project.ID, Limit: 3})
	if err != nil || len(memories) != 0 || project.RemoteURL != "" {
		return memories, err
	}
	// Existing path-scoped memories may use a different spelling of this checkout (for
	// example, /var rather than /private/var). Keep stored IDs intact and only accept an
	// alias whose path resolves to this exact root and whose ID was derived from that path.
	projects, err := store.KnownProjects()
	if err != nil {
		return nil, err
	}
	for _, alias := range projects {
		if alias.ID == project.ID || alias.ID != learning.ProjectID(alias) || !filepath.IsAbs(alias.Path) {
			continue
		}
		root, err := filepath.EvalSymlinks(alias.Path)
		if err != nil || root != repo {
			continue
		}
		memories, err = store.ListMemories(learning.Query{ProjectID: alias.ID, Limit: 3})
		if err != nil || len(memories) != 0 {
			return memories, err
		}
	}
	return nil, nil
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

func (s *session) render(harness string, memories []asymptoteobserve.LearningMemoryV1) string {
	var out strings.Builder
	// Only carry fields that appear in the brief through the redactor. Never copy tool output,
	// raw fields, approval reasons, or an imported summary into this surface.
	event := asymptoteobserve.Event{Prompt: &asymptoteobserve.PromptInfo{Text: s.prompt.Text}}
	if s.cmd != nil && s.cmd.exit != nil && *s.cmd.exit != 0 {
		event.Command = &asymptoteobserve.CommandInfo{Command: s.cmd.text}
	}
	clean := asymptoteobserve.SanitizeEvent(event, 32*1024)
	harness = excerpt(asymptoteobserve.CleanString(asymptoteobserve.HarnessDisplayName(harness), 48, true), 48)
	fmt.Fprintf(&out, "%s%s (%s)\n", sessionbrief.Header, harness, s.at.UTC().Format("2006-01-02 15:04 UTC"))
	if text := excerpt(clean.Prompt.Text, 240); text != "" {
		fmt.Fprintf(&out, "Asked: %s\n", strconv.QuoteToGraphic(text))
	}
	if clean.Command != nil {
		fmt.Fprintf(&out, "Last recorded command failed (exit %d): %s\n", *s.cmd.exit, strconv.QuoteToGraphic(excerpt(clean.Command.Command, 140)))
	}
	if s.denied {
		out.WriteString("An approval was denied in that session.\n")
	}
	for _, m := range memories {
		title := excerpt(asymptoteobserve.CleanString(m.Title, 4096, true), 72)
		if title == "" {
			continue
		}
		line := "Approved project memory: " + strconv.QuoteToGraphic(title) + "\n"
		if out.Len()+len(line) > sessionbrief.MaxBytes {
			break
		}
		out.WriteString(line)
	}
	// A hard final check also protects the cap when format or field budgets change.
	if out.Len() > sessionbrief.MaxBytes {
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
	root, err := sessionbrief.Repository(directory)
	return err == nil && root == repo
}
