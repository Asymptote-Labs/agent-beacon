package handoff

import (
	"path/filepath"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/piformat"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/pisession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/primesession"
)

// Pi and Prime Agent keep one JSONL transcript per session, opened by a header line that names the
// session, where it ran and its git branch. Prime Agent is a Pi fork with the same transcript
// format and a second root for subagent transcripts.

type piSource struct{ dir string }

func (s *piSource) Harness() string { return HarnessPi }

// store reads dir as Pi's sessions directory, as `beacon endpoint pi sync --sessions-dir` does.
func (s *piSource) store() (*piformat.Store, error) { return pisession.Runtime.NewStore(s.dir, "") }

func (s *piSource) List() ([]Session, error) {
	refs, err := listStore(s.store)
	if err != nil {
		return nil, err
	}
	sessions := make([]Session, 0, len(refs))
	for _, ref := range refs {
		sessions = append(sessions, Session{
			Harness:    HarnessPi,
			ID:         ref.ID,
			Title:      oneLine(piformat.ReadFirstPrompt(ref.Path)),
			Directory:  ref.Workspace,
			Branch:     piHeaderBranch(ref.Header),
			SourcePath: ref.Path,
			UpdatedAt:  unixMS(ref.ModTimeMS),
		})
	}
	return sessions, nil
}

func (s *piSource) Events(session Session) ([]schema.Event, error) {
	return storedEvents(s.store, session,
		func(ref piformat.SessionRef) bool { return ref.ID == session.ID && ref.Path == session.SourcePath },
		func(store *piformat.Store, ref piformat.SessionRef) ([]schema.Event, error) {
			entries, _, err := store.Read(ref)
			if err != nil {
				return nil, err
			}
			return mappedEvents(pisession.Runtime.MapSession(ref, entries, piformat.MapOptions{}), func(m *piformat.MappedEvent) schema.Event { return m.Event }), nil
		})
}

type primeSource struct{ dir string }

func (s *primeSource) Harness() string { return HarnessPrime }

// store reads dir as Prime Agent's agent directory, which holds both of its session roots. Empty
// means the default, honouring PRIME_AGENT_CODING_AGENT_DIR as `beacon endpoint prime sync` does.
func (s *primeSource) store() (*piformat.Store, error) {
	if s.dir == "" {
		return primesession.Runtime.NewStore("", "")
	}
	return primesession.Runtime.NewStore(filepath.Join(s.dir, "sessions"), filepath.Join(s.dir, primesession.Runtime.ArtifactsSubdir))
}

func (s *primeSource) List() ([]Session, error) {
	refs, err := listStore(s.store)
	if err != nil {
		return nil, err
	}
	sessions := make([]Session, 0, len(refs))
	for _, ref := range refs {
		parent := piHeaderString(ref.Header, "parentSession")
		sessions = append(sessions, Session{
			Harness:    HarnessPrime,
			ID:         ref.ID,
			Title:      oneLine(piformat.ReadFirstPrompt(ref.Path)),
			Directory:  ref.Workspace,
			Branch:     piHeaderBranch(ref.Header),
			SourcePath: ref.Path,
			Store:      ref.Kind,
			UpdatedAt:  unixMS(ref.ModTimeMS),
			// Subagent transcripts live under session-artifacts and name the session that spawned them.
			Subagent: ref.Kind == piformat.KindArtifact || parent != "",
			ParentID: parent,
		})
	}
	return sessions, nil
}

func (s *primeSource) Events(session Session) ([]schema.Event, error) {
	return storedEvents(s.store, session,
		func(ref piformat.SessionRef) bool { return ref.ID == session.ID && ref.Path == session.SourcePath },
		func(store *piformat.Store, ref piformat.SessionRef) ([]schema.Event, error) {
			entries, _, err := store.Read(ref)
			if err != nil {
				return nil, err
			}
			return mappedEvents(primesession.Runtime.MapSession(ref, entries, piformat.MapOptions{SubagentOf: piHeaderString(ref.Header, "parentSession")}), func(m *piformat.MappedEvent) schema.Event { return m.Event }), nil
		})
}

func piHeaderString(header map[string]interface{}, key string) string {
	value, _ := header[key].(string)
	return strings.TrimSpace(value)
}

func piHeaderBranch(header map[string]interface{}) string {
	git, _ := header["git"].(map[string]interface{})
	branch, _ := git["branch"].(string)
	return strings.TrimSpace(branch)
}
