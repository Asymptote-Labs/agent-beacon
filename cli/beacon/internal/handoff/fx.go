package handoff

import (
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/fxsession"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// fx keeps one directory per session: an append-only events.jsonl and a session.json manifest that
// names the workspace the session is bound to now. fx records no title and no git branch.

type fxSource struct{ dir string }

func (s *fxSource) Harness() string { return HarnessFx }

// store reads dir as fx's sessions directory, as `beacon endpoint fx sync --sessions-dir` does.
func (s *fxSource) store() (*fxsession.Store, error) { return fxsession.NewStore(s.dir) }

func (s *fxSource) List() ([]Session, error) {
	refs, err := listStore(s.store)
	if err != nil {
		return nil, err
	}
	sessions := make([]Session, 0, len(refs))
	for _, ref := range refs {
		head := fxsession.ReadHead(ref.EventsLog)
		session := Session{
			Harness:    HarnessFx,
			ID:         ref.ID,
			Title:      oneLine(head.FirstPrompt),
			Directory:  head.Workspace,
			SourcePath: ref.EventsLog,
			UpdatedAt:  unixMS(ref.ModTimeUnixMS),
		}
		// The manifest is fx's own projection of the session. Its workspace follows a session that
		// was rebound to another directory, which the log's first event does not.
		if m := ref.Manifest; m != nil {
			if dir := asymptoteobserve.FirstNonEmpty(m.WorkspaceRoot, m.OriginWorkspaceRoot); dir != "" {
				session.Directory = dir
			}
			if m.UpdatedAtMS > 0 {
				session.UpdatedAt = unixMS(m.UpdatedAtMS)
			}
		}
		sessions = append(sessions, session)
	}
	return sessions, nil
}

func (s *fxSource) Events(session Session) ([]schema.Event, error) {
	return storedEvents(s.store, session,
		func(ref fxsession.SessionRef) bool {
			return ref.ID == session.ID && ref.EventsLog == session.SourcePath
		},
		func(store *fxsession.Store, ref fxsession.SessionRef) ([]schema.Event, error) {
			entries, _, err := store.Read(ref)
			if err != nil {
				return nil, err
			}
			return mappedEvents(fxsession.MapSession(ref, entries, fxsession.MapOptions{}), func(m *fxsession.MappedEvent) schema.Event { return m.Event }), nil
		})
}
