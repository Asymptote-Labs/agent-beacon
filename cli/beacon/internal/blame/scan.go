package blame

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/writer"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/gitlink"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// promptRec is one prompt.submitted event: when it was submitted, the turn it opened, and its text.
type promptRec struct {
	at   time.Time
	id   string
	text string
}

// writeRec is one file write: when it happened, the turn (prompt.id) it belonged to, and the set of
// trimmed lines that write's diff added. The added set is per write, not per file, so a line added
// in one turn keeps that turn's prompt even when a later turn of the same session edits the file
// again before the commit.
type writeRec struct {
	at       time.Time
	promptID string
	added    map[string]bool
}

// sessionScan is what the runtime log says one session did in the window, for the purpose of
// blame: the prompts it submitted, each file it wrote (with the turn and time of every write), and
// the lines each write added. gitlink.ReadEvidence decides *whether* a session wrote a file -- it
// reads shell and apply_patch writes too, and blame reuses it for that. This scan adds the two
// things ReadEvidence does not keep and blame needs: the prompt behind a write, and the added-line
// text that disambiguates two sessions that touched the same file.
type sessionScan struct {
	link       gitlink.Link
	workingDir string
	prompts    []promptRec
	// writes maps a repository-relative path to every write of it, in the order the log lists them;
	// the lookups scan for the most recent within a commit's window, so the slice is not kept sorted.
	writes map[string][]writeRec
}

// prompt returns the prompt that opened turn id, and otherwise the latest prompt submitted at or
// before at: the two-tier lookup the issue specifies. It returns the prompt's text and its own turn
// id (which the turn's other events share, so --show can scope by it); ok is false when the session
// submitted no prompt that qualifies.
func (s *sessionScan) prompt(id string, at time.Time) (text, promptID string, ok bool) {
	if id != "" {
		for i := range s.prompts {
			if s.prompts[i].id == id {
				return s.prompts[i].text, s.prompts[i].id, true
			}
		}
	}
	best := -1
	for i := range s.prompts {
		if s.prompts[i].at.After(at) {
			continue
		}
		if best < 0 || s.prompts[i].at.After(s.prompts[best].at) {
			best = i
		}
	}
	if best < 0 {
		return "", "", false
	}
	return s.prompts[best].text, s.prompts[best].id, true
}

// lastWrite returns the most recent write of rel inside the commit's window w, and false when the
// session has none there. The window bounds both ends so a write made for a different commit -- an
// earlier one, or a later edit of the same file before another commit -- is never counted as this
// commit's; it mirrors the span beacon git link used when it linked the session.
func (s *sessionScan) lastWrite(rel string, w window) (writeRec, bool) {
	var best writeRec
	found := false
	for _, rec := range s.writes[rel] {
		if !w.contains(rec.at) {
			continue
		}
		if !found || rec.at.After(best.at) {
			best, found = rec, true
		}
	}
	return best, found
}

// promptWrite returns the write whose prompt blame shows for a line: the most recent in-window write
// of rel whose diff added the line's own text, falling back to the most recent in-window write when
// none added it (a hand-edited line, or a shell write that carried no diff). Preferring the write
// that added the line keeps a line added in an early turn on that turn's prompt even when the same
// session edited the file again in a later turn before the commit.
func (s *sessionScan) promptWrite(rel, content string, w window) (writeRec, bool) {
	trimmed := strings.TrimSpace(content)
	var match, last writeRec
	haveMatch, haveLast := false, false
	for _, rec := range s.writes[rel] {
		if !w.contains(rec.at) {
			continue
		}
		if !haveLast || rec.at.After(last.at) {
			last, haveLast = rec, true
		}
		if rec.added[trimmed] && (!haveMatch || rec.at.After(match.at)) {
			match, haveMatch = rec, true
		}
	}
	if haveMatch {
		return match, true
	}
	return last, haveLast
}

// addedLine reports whether any in-window write of rel added line (compared trimmed). It separates
// two sessions that both wrote the file for one commit: the one whose diff added this line wins.
func (s *sessionScan) addedLine(rel, line string, w window) bool {
	trimmed := strings.TrimSpace(line)
	for _, rec := range s.writes[rel] {
		if w.contains(rec.at) && rec.added[trimmed] {
			return true
		}
	}
	return false
}

// scanSessions reads the runtime log at logPath for what every session did between since and until,
// both inclusive. It mirrors gitlink.ReadEvidence's bounded, newest-first walk of the local log
// view, so it costs no more than that and stops at the first archive older than the window.
func scanSessions(ctx context.Context, repo gitlink.Repo, logPath string, since, until time.Time) (map[string]*sessionScan, error) {
	// Prompts are read from before the window. A turn's prompt.submitted can precede the commit's
	// window start -- the user types the prompt, the agent writes the file minutes later, the commit
	// lands hours after that -- while the write it produced is in-window evidence. Reading prompts
	// back one maxLookback keeps that prompt findable, by id or as the write's nearest preceding
	// prompt; writes stay bounded by the window, so no earlier commit's write is ever counted.
	promptSince := since.Add(-gitlink.DefaultMaxLookback)
	sessions := map[string]*sessionScan{}
	pending := map[string][]pendingWrite{}
	for _, path := range writer.LocalViewLogPaths(logPath) {
		info, err := os.Stat(path)
		if err != nil {
			continue
		}
		if info.ModTime().Before(promptSince) {
			break
		}
		if err := scanLogFile(ctx, path, repo, promptSince, since, until, sessions, pending); err != nil {
			return nil, err
		}
	}
	// A relative path waits for the session's working directory, which a later event may be the
	// first to report -- the same deferral ReadEvidence makes.
	for key, writes := range pending {
		session := sessions[key]
		if session == nil || session.workingDir == "" {
			continue
		}
		for _, p := range writes {
			if rel, ok := repo.RelPath(p.path, session.workingDir); ok {
				session.recordWrite(rel, p.at, p.promptID, p.added)
			}
		}
	}
	return sessions, nil
}

type pendingWrite struct {
	path     string
	at       time.Time
	promptID string
	added    []string
}

func (s *sessionScan) recordWrite(rel string, at time.Time, promptID string, added []string) {
	if s.writes == nil {
		s.writes = map[string][]writeRec{}
	}
	rec := writeRec{at: at, promptID: promptID}
	if len(added) > 0 {
		rec.added = make(map[string]bool, len(added))
		for _, line := range added {
			rec.added[line] = true
		}
	}
	s.writes[rel] = append(s.writes[rel], rec)
}

func scanLogFile(ctx context.Context, path string, repo gitlink.Repo, promptSince, since, until time.Time,
	sessions map[string]*sessionScan, pending map[string][]pendingWrite) error {
	file, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	defer file.Close()
	reader := bufio.NewReaderSize(file, 64*1024)
	sessionKey := []byte(`"session"`)
	for n := 0; ; n++ {
		if n%4096 == 0 && ctx.Err() != nil {
			return ctx.Err()
		}
		line, err := readLine(reader, maxLineBytes)
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if !bytes.Contains(line, sessionKey) {
			continue
		}
		var event schema.Event
		if err := json.Unmarshal(line, &event); err != nil {
			continue
		}
		if event.Session == nil || strings.TrimSpace(event.Session.ID) == "" {
			continue
		}
		at, err := schema.ParseTimestamp(event.Timestamp)
		if err != nil || at.After(until) {
			continue
		}
		// A prompt is kept from promptSince, so a turn whose prompt preceded the window is still
		// found; every other event (the writes) stays bounded by the window's own start.
		lower := since
		if event.Event.Action == "prompt.submitted" {
			lower = promptSince
		}
		if at.Before(lower) {
			continue
		}
		link := gitlink.Link{
			Harness:   asymptoteobserve.EventHarness(&event),
			SessionID: strings.TrimSpace(event.Session.ID),
		}
		if !link.Valid() {
			continue
		}
		key := link.Key()
		session := sessions[key]
		if session == nil {
			session = &sessionScan{link: link}
			sessions[key] = session
		}
		cwd := event.Session.WorkingDirectory
		if session.workingDir == "" && filepath.IsAbs(cwd) {
			session.workingDir = filepath.Clean(cwd)
		}
		recordEvent(repo, session, pending, key, event, at)
	}
}

// recordEvent folds one event into the session: a submitted prompt, or a file write with its turn
// and the lines it added. Only file events are read here; whether a session wrote a file at all is
// gitlink.ReadEvidence's call, which reads shell and apply_patch writes too.
func recordEvent(repo gitlink.Repo, session *sessionScan, pending map[string][]pendingWrite, key string, event schema.Event, at time.Time) {
	if event.Event.Action == "prompt.submitted" {
		if text := promptText(&event); text != "" {
			session.prompts = append(session.prompts, promptRec{at: at, id: asymptoteobserve.PromptID(&event), text: text})
		}
		return
	}
	if event.File == nil || event.File.Path == "" || event.Event.Action == "tool.failed" {
		return
	}
	op := strings.ToLower(strings.TrimSpace(event.File.Operation))
	if !writeActions[event.Event.Action] && !writeOperations[op] {
		return
	}
	added := diffAddedLines(event.File.Diff)
	promptID := asymptoteobserve.PromptID(&event)
	base := event.Session.WorkingDirectory
	if base == "" {
		base = session.workingDir
	}
	if rel, ok := repo.RelPath(event.File.Path, base); ok {
		session.recordWrite(rel, at, promptID, added)
	} else if !filepath.IsAbs(event.File.Path) && base == "" {
		pending[key] = append(pending[key], pendingWrite{path: event.File.Path, at: at, promptID: promptID, added: added})
	}
}

// writeActions and writeOperations mirror gitlink.evidence: the file.operation and event actions
// that change a file, so blame reads a write exactly as attribution does.
var writeActions = map[string]bool{
	"file.created": true, "file.modified": true, "file.deleted": true, "file.edited": true,
}

var writeOperations = map[string]bool{
	"create": true, "modify": true, "delete": true, "write": true, "edit": true, "rename": true, "move": true,
}

// promptText is a prompt event's text: PromptInfo.Text when retained whole, else its prompt.text
// content excerpts joined in offset order, so an excerpted log still yields the prompt's opening.
func promptText(event *schema.Event) string {
	if event.Prompt != nil && strings.TrimSpace(event.Prompt.Text) != "" {
		return event.Prompt.Text
	}
	if event.Content == nil || len(event.Content.Excerpts) == 0 {
		return ""
	}
	var parts []asymptoteobserve.ContentExcerpt
	for _, x := range event.Content.Excerpts {
		if x.Field == "prompt.text" {
			parts = append(parts, x)
		}
	}
	if len(parts) == 0 {
		return ""
	}
	sort.Slice(parts, func(i, j int) bool { return parts[i].Offset < parts[j].Offset })
	var b strings.Builder
	for _, p := range parts {
		b.WriteString(p.Text)
	}
	return b.String()
}

// diffAddedLines returns the trimmed text of every line a unified diff adds, less the +++ header.
// Blame compares these to the committed line to tell apart two sessions that wrote one file.
func diffAddedLines(diff string) []string {
	if diff == "" {
		return nil
	}
	var added []string
	for _, line := range strings.Split(diff, "\n") {
		if !strings.HasPrefix(line, "+") || strings.HasPrefix(line, "+++") {
			continue
		}
		if trimmed := strings.TrimSpace(line[1:]); trimmed != "" {
			added = append(added, trimmed)
		}
	}
	return added
}

// maxLineBytes bounds one log line, as gitlink.evidence does: a longer line is corrupt or foreign
// and is skipped rather than allowed to end the scan.
const maxLineBytes = 4 * 1024 * 1024

// readLine returns the next line without its newline. A line longer than max is consumed and
// returned empty, so the caller moves past it. It mirrors gitlink.evidence.readLine; the two are
// kept apart only because that one is unexported.
func readLine(r *bufio.Reader, max int) ([]byte, error) {
	var line []byte
	tooLong := false
	for {
		chunk, err := r.ReadSlice('\n')
		if !tooLong {
			if len(line)+len(chunk) > max {
				tooLong, line = true, nil
			} else {
				line = append(line, chunk...)
			}
		}
		switch err {
		case nil:
			if tooLong {
				return []byte{}, nil
			}
			return bytes.TrimRight(line, "\r\n"), nil
		case bufio.ErrBufferFull:
			continue
		case io.EOF:
			if len(line) == 0 && !tooLong {
				return nil, io.EOF
			}
			if tooLong {
				return []byte{}, nil
			}
			return line, nil
		default:
			return nil, err
		}
	}
}
