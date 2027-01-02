package handoff

import (
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"sort"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/claudesession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/clinesession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/codexsession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/opencodesession"
)

func unixMS(ms int64) time.Time {
	if ms <= 0 {
		return time.Time{}
	}
	return time.UnixMilli(ms).UTC()
}

func oneLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

type claudeSource struct{ dir string }

// claudeStoreRecorded is the Store of a Claude Code session whose transcript lies outside the
// projects directory, found through the transcripts Beacon's hooks recorded. Claude Code looks a
// session id up under its projects directory only, so such a session reopens by its transcript
// path.
const claudeStoreRecorded = "recorded"

func (s *claudeSource) Harness() string { return HarnessClaude }

func (s *claudeSource) store() (*claudesession.Store, error) { return claudesession.NewStore(s.dir) }

func (s *claudeSource) List() ([]Session, error) {
	refs, err := listStore(s.store)
	if err != nil {
		return nil, err
	}
	sessions := make([]Session, 0, len(refs))
	for _, ref := range refs {
		session := Session{
			Harness:    HarnessClaude,
			ID:         ref.ID,
			Directory:  ref.ProjectPath,
			SourcePath: ref.Path,
			UpdatedAt:  unixMS(ref.ModTimeUnixMS),
			Subagent:   ref.IsSidechain,
			ParentID:   ref.ParentSessionID,
		}
		if ref.Recorded {
			session.Store = claudeStoreRecorded
		}
		var indexTitle string
		if ref.Index != nil {
			indexTitle = oneLine(asymptoteobserve.FirstNonBlank(ref.Index.Summary, ref.Index.FirstPrompt))
			session.Branch = ref.Index.GitBranch
		}
		// The name Claude Code's own list shows comes first: the one the person gave the session,
		// else the one Claude Code generated.
		titles := claudesession.ReadTitles(ref)
		session.Title = asymptoteobserve.FirstNonBlank(oneLine(titles.Title()), indexTitle)
		if session.Title == "" || session.Branch == "" {
			// List already read the head when the index did not name the workspace.
			h := ref.Head
			if h == nil {
				read := claudesession.ReadHead(ref.Path)
				h = &read
			}
			session.Title = asymptoteobserve.FirstNonBlank(session.Title, oneLine(h.FirstPrompt))
			session.Branch = asymptoteobserve.FirstNonEmpty(session.Branch, h.GitBranch)
		}
		sessions = append(sessions, session)
	}
	return sessions, nil
}

type codexSource struct{ dir string }

func (s *codexSource) Harness() string { return HarnessCodex }

func (s *codexSource) store() (*codexsession.Store, error) { return codexsession.NewStore(s.dir) }

func (s *codexSource) List() ([]Session, error) {
	refs, err := listStore(s.store)
	if err != nil {
		return nil, err
	}
	// A thread can own more than one rollout file, each carrying the thread's id. The newest file
	// stands for the thread.
	newest := map[string]codexsession.SessionRef{}
	for _, ref := range refs {
		if current, ok := newest[ref.ID]; !ok || ref.ModTimeUnixMS >= current.ModTimeUnixMS {
			newest[ref.ID] = ref
		}
	}
	sessions := make([]Session, 0, len(newest))
	for _, ref := range newest {
		session := Session{
			Harness:    HarnessCodex,
			ID:         ref.ID,
			Directory:  ref.Workspace,
			SourcePath: ref.Path,
			UpdatedAt:  unixMS(ref.ModTimeUnixMS),
		}
		if ref.Index != nil {
			session.Title = oneLine(ref.Index.ThreadName)
		}
		if session.Title == "" {
			// Codex's resume picker shows an unnamed thread by its first prompt; so does the list.
			// Finding it can mean reading megabytes of inline images ahead of it, so it is read only
			// for a session the listing returns or matches a query against.
			path := ref.Path
			session.readTitle = func() string {
				// The preview is a prompt: it can hold a secret and be any length, so it is redacted
				// and cut like the brief's own quoted request before the brief, list --json or a
				// share title shows it.
				return clip(asymptoteobserve.RedactString(oneLine(codexsession.ReadPreview(path))), briefTitleRunes)
			}
		}
		sessions = append(sessions, session)
	}
	sort.Slice(sessions, func(i, j int) bool { return sessions[i].ID < sessions[j].ID })
	return sessions, nil
}

type openCodeSource struct{ dir string }

func (s *openCodeSource) Harness() string { return HarnessOpenCode }

func (s *openCodeSource) store() (*opencodesession.Store, error) {
	return opencodesession.NewStore(s.dir)
}

func (s *openCodeSource) List() ([]Session, error) {
	// OpenCode reads two stores; List returns what it could read alongside any error.
	refs, err := listStore(s.store)
	sessions := make([]Session, 0, len(refs))
	for _, ref := range refs {
		sessions = append(sessions, Session{
			Harness:    HarnessOpenCode,
			ID:         ref.ID,
			Title:      oneLine(asymptoteobserve.FirstNonBlank(ref.Title, ref.Preview)),
			Directory:  ref.Directory,
			SourcePath: ref.SourcePath,
			Store:      string(ref.Kind),
			UpdatedAt:  unixMS(ref.UpdatedAtUnixMS),
			Subagent:   ref.RelationshipType == "subagent",
			ParentID:   relatedParent(ref.RelationshipType, ref.RelatedTo),
		})
	}
	return sessions, err
}

type kiloSource struct{ dir string }

func (s *kiloSource) Harness() string { return HarnessKiloCode }

func (s *kiloSource) store() (*opencodesession.Store, error) {
	return opencodesession.NewStoreForHarness(s.dir, opencodesession.HarnessKilo)
}

func (s *kiloSource) List() ([]Session, error) {
	// Kilo reads the same two stores OpenCode does; List returns what it could read alongside
	// any error.
	refs, err := listStore(s.store)
	sessions := make([]Session, 0, len(refs))
	for _, ref := range refs {
		sessions = append(sessions, Session{
			Harness:    HarnessKiloCode,
			ID:         ref.ID,
			Title:      oneLine(asymptoteobserve.FirstNonBlank(ref.Title, ref.Preview)),
			Directory:  ref.Directory,
			SourcePath: ref.SourcePath,
			Store:      string(ref.Kind),
			UpdatedAt:  unixMS(ref.UpdatedAtUnixMS),
			Subagent:   ref.RelationshipType == "subagent",
			ParentID:   relatedParent(ref.RelationshipType, ref.RelatedTo),
		})
	}
	return sessions, err
}

type clineSource struct{ dir string }

func (s *clineSource) Harness() string { return HarnessCline }

func (s *clineSource) store() (*clinesession.Store, error) { return clinesession.NewStore(s.dir) }

func (s *clineSource) List() ([]Session, error) {
	refs, err := listStore(s.store)
	if err != nil {
		return nil, err
	}
	// A task can be stored both as a CLI session and in the older task history under one id. The
	// CLI session is the copy `cline --id` reopens, so it wins.
	byID := map[string]Session{}
	for _, ref := range refs {
		// Kanban cards are Cline's board view of work, not sessions the CLI can reopen.
		if ref.Kind == clinesession.SourceKanban {
			continue
		}
		if prev, ok := byID[ref.ID]; ok && prev.Store == clinesession.SourceMessages {
			continue
		}
		byID[ref.ID] = Session{
			Harness:    HarnessCline,
			ID:         ref.ID,
			Title:      oneLine(asymptoteobserve.FirstNonBlank(ref.Title, ref.Preview)),
			Directory:  ref.Directory,
			SourcePath: ref.SourcePath,
			UpdatedAt:  unixMS(ref.UpdatedAtUnixMS),
			Store:      ref.Kind,
			Subagent:   ref.RelationshipType == "subagent",
			ParentID:   relatedParent(ref.RelationshipType, ref.RelatedTo),
		}
	}
	sessions := make([]Session, 0, len(byID))
	for _, session := range byID {
		sessions = append(sessions, session)
	}
	sort.Slice(sessions, func(i, j int) bool { return sessions[i].ID < sessions[j].ID })
	return sessions, nil
}

func relatedParent(relationship, relatedTo string) string {
	if relationship != "subagent" {
		return ""
	}
	parent, _, _ := strings.Cut(relatedTo, "#")
	return parent
}
