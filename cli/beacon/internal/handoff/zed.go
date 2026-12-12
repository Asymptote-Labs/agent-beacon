package handoff

import (
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/zedsession"
)

// Zed keeps one row per thread in a SQLite store (threads.db): the conversation is a compressed JSON
// blob, and the title, working directory and parent thread are columns beside it. Zed's built-in
// agent has no CLI to reopen a thread, so a Zed session is only ever continued in another runtime.

type zedSource struct{ dir string }

func (s *zedSource) Harness() string { return HarnessZed }

// store reads dir as Zed's data directory, as `beacon endpoint zed sync --data-dir` does. Opening
// it cannot fail; the error is listStore's and storedEvents' shape.
func (s *zedSource) store() (*zedsession.Store, error) { return zedsession.NewStore(s.dir), nil }

func (s *zedSource) List() ([]Session, error) {
	// Not listStore: every thread's source path is the store's one database.
	store, _ := s.store()
	if !store.Exists() {
		return nil, nil
	}
	refs, err := store.List()
	if err != nil {
		return nil, err
	}
	sessions := make([]Session, 0, len(refs))
	for _, ref := range refs {
		sessions = append(sessions, Session{
			Harness:    HarnessZed,
			ID:         ref.ID,
			Title:      oneLine(ref.Title),
			Directory:  ref.WorkingDirectory,
			SourcePath: store.DBPath,
			ParentID:   ref.ParentID,
			// A thread with a parent is a subagent thread Zed spawned; it is listed only on request,
			// because continuing it continues a fragment of the parent's task.
			Subagent:  ref.ParentID != "",
			UpdatedAt: unixMS(ref.ModTimeUnixMS),
		})
	}
	return sessions, nil
}

func (s *zedSource) Events(session Session) ([]schema.Event, error) {
	return storedEvents(s.store, session,
		func(ref zedsession.SessionRef) bool { return ref.ID == session.ID },
		func(store *zedsession.Store, ref zedsession.SessionRef) ([]schema.Event, error) {
			data, err := store.Read(ref)
			if err != nil {
				return nil, err
			}
			return mappedEvents(zedsession.MapSession(data, zedsession.MapOptions{}), func(m *zedsession.MappedEvent) schema.Event { return m.Event }), nil
		})
}
