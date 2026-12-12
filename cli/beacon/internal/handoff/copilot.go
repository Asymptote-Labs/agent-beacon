package handoff

import (
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/copilotsession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
)

// GitHub Copilot CLI keeps each session in its own directory under session-state: an events.jsonl
// log, and a workspace.yaml naming the session, where it ran and its git branch.

type copilotSource struct{ dir string }

func (s *copilotSource) Harness() string { return HarnessCopilot }

// store reads dir as Copilot's own directory, as `beacon endpoint copilot sync --copilot-dir` does.
func (s *copilotSource) store() (*copilotsession.Store, error) { return copilotsession.NewStore(s.dir) }

func (s *copilotSource) List() ([]Session, error) {
	refs, err := listStore(s.store)
	if err != nil {
		return nil, err
	}
	sessions := make([]Session, 0, len(refs))
	for _, ref := range refs {
		var meta copilotsession.WorkspaceMeta
		if ref.Meta != nil {
			meta = *ref.Meta
		}
		title := meta.Name
		directory := asymptoteobserve.FirstNonEmpty(meta.CWD, meta.GitRoot)
		branch := meta.Branch
		if strings.TrimSpace(title) == "" || strings.TrimSpace(directory) == "" || strings.TrimSpace(branch) == "" {
			// workspace.yaml is written alongside the log and can be missing or not yet named; the
			// log's head records the first prompt and the session's starting context.
			head := copilotsession.ReadHead(ref.Path)
			title = asymptoteobserve.FirstNonBlank(title, head.FirstPrompt)
			directory = asymptoteobserve.FirstNonEmpty(directory, head.CWD)
			branch = asymptoteobserve.FirstNonEmpty(branch, head.Branch)
		}
		sessions = append(sessions, Session{
			Harness:    HarnessCopilot,
			ID:         ref.ID,
			Title:      oneLine(title),
			Directory:  strings.TrimSpace(directory),
			Branch:     strings.TrimSpace(branch),
			SourcePath: ref.Path,
			UpdatedAt:  unixMS(ref.ModTimeUnixMS),
		})
	}
	return sessions, nil
}

func (s *copilotSource) Events(session Session) ([]schema.Event, error) {
	return storedEvents(s.store, session,
		func(ref copilotsession.SessionRef) bool {
			return ref.ID == session.ID && ref.Path == session.SourcePath
		},
		func(store *copilotsession.Store, ref copilotsession.SessionRef) ([]schema.Event, error) {
			records, _, err := store.Read(ref)
			if err != nil {
				return nil, err
			}
			return mappedEvents(copilotsession.MapSession(ref, records, copilotsession.MapOptions{}), func(m *copilotsession.MappedEvent) schema.Event { return m.Event }), nil
		})
}
