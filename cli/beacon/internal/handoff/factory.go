package handoff

import (
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/factorysession"
)

// Factory Droid keeps one JSONL transcript per session under a directory named for where it ran,
// opened by a session_start record that carries its title and working directory.

type factorySource struct{ dir string }

func (s *factorySource) Harness() string { return HarnessFactory }

// store reads dir as Factory's sessions directory, as `beacon endpoint factory sync --sessions-dir`
// does.
func (s *factorySource) store() (*factorysession.Store, error) {
	return factorysession.NewStore(s.dir)
}

func (s *factorySource) List() ([]Session, error) {
	refs, err := listStore(s.store)
	if err != nil {
		return nil, err
	}
	sessions := make([]Session, 0, len(refs))
	for _, ref := range refs {
		sessions = append(sessions, Session{
			Harness:    HarnessFactory,
			ID:         ref.ID,
			Title:      oneLine(ref.Title),
			Directory:  ref.CWD,
			SourcePath: ref.Path,
			UpdatedAt:  unixMS(ref.ModTimeUnixMS),
		})
	}
	return sessions, nil
}

func (s *factorySource) Events(session Session) ([]schema.Event, error) {
	return storedEvents(s.store, session,
		func(ref factorysession.SessionRef) bool {
			return ref.ID == session.ID && ref.Path == session.SourcePath
		},
		func(store *factorysession.Store, ref factorysession.SessionRef) ([]schema.Event, error) {
			records, _, err := store.Read(ref)
			if err != nil {
				return nil, err
			}
			return mappedEvents(factorysession.MapSession(ref, records, factorysession.MapOptions{}), func(m *factorysession.MappedEvent) schema.Event { return m.Event }), nil
		})
}
