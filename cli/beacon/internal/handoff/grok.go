package handoff

import (
	"encoding/json"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"os"
	"path/filepath"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/groksession"
)

// Grok Build keeps one directory per session, named by the session's id, under a directory named
// for the working directory it ran in. summary.json indexes the session.

type grokSource struct{ dir string }

func (s *grokSource) Harness() string { return HarnessGrok }

// store reads dir as Grok's sessions directory, as `beacon endpoint grok sync --sessions-dir` does.
func (s *grokSource) store() (*groksession.Store, error) { return groksession.NewStore(s.dir) }

func (s *grokSource) List() ([]Session, error) {
	store, err := s.store()
	if err != nil {
		return nil, err
	}
	if !store.Exists() {
		return nil, nil
	}
	refs, err := store.List()
	if err != nil {
		return nil, err
	}
	sessions := make([]Session, 0, len(refs))
	for _, ref := range refs {
		var summary groksession.Summary
		if ref.Summary != nil {
			summary = *ref.Summary
		}
		title := oneLine(asymptoteobserve.FirstNonBlank(summary.GeneratedTitle, summary.SessionSummary))
		if title == "" {
			title = oneLine(readGrokFirstPrompt(filepath.Join(ref.SourcePath, "chat_history.jsonl")))
		}
		sessions = append(sessions, Session{
			Harness:    HarnessGrok,
			ID:         ref.ID,
			Title:      title,
			Directory:  grokWorkingDirectory(ref),
			Branch:     strings.TrimSpace(summary.HeadBranch),
			SourcePath: ref.SourcePath,
			UpdatedAt:  unixMS(ref.ModTimeUnixMS),
			// Grok reserves the subagent namespace of session kinds for the child sessions it
			// spawns, which live in the same sessions tree as the sessions a person started.
			Subagent: strings.HasPrefix(strings.ToLower(strings.TrimSpace(summary.SessionKind)), "subagent"),
		})
	}
	return sessions, nil
}

func (s *grokSource) Events(session Session) ([]schema.Event, error) {
	data, opts, err := s.read(session)
	if err != nil {
		return nil, err
	}
	return grokEvents(groksession.MapSession(data, opts)), nil
}

// BriefEvents reads the session as it stands. Events, which `beacon share` reads, holds back what
// the sync holds back -- a reply still streaming, the rows of a turn not yet over -- for the ids a
// later read gives them; a brief is read once, and its next agent needs the session's last prompt
// and reply.
func (s *grokSource) BriefEvents(session Session) ([]schema.Event, error) {
	data, opts, err := s.read(session)
	if err != nil {
		return nil, err
	}
	opts.Settled = true
	return grokEvents(groksession.MapSession(data, opts)), nil
}

// AlternateEvents reads a ~/.grok/sessions session's conversation from the file Events does not:
// chat_history.jsonl for one Events reads from updates.jsonl, and the other way round. A trace
// shared before Beacon read updates.jsonl names its events by chat_history.jsonl's lines, and is
// continued under them.
func (s *grokSource) AlternateEvents(session Session) ([]schema.Event, bool, error) {
	data, opts, err := s.read(session)
	if err != nil {
		return nil, false, err
	}
	alternate, ok := groksession.AlternateMapOptions(data, opts)
	if !ok {
		return nil, false, nil
	}
	return grokEvents(groksession.MapSession(data, alternate)), true, nil
}

// read reads session from the store, with the options that map it as the sync did. The sync's
// counts of file rewrites keep the ids of a compacted session's events apart from the ones its
// earlier version produced, and the file it read the conversation from keeps them the ids the log
// has; a share upserts by id. The per-user sync's cursors come first, then the system sync's,
// which `--system` and the install-time backfill keep.
func (s *grokSource) read(session Session) (groksession.SessionData, groksession.MapOptions, error) {
	store, err := s.store()
	if err != nil {
		return groksession.SessionData{}, groksession.MapOptions{}, err
	}
	refs, err := store.List()
	if err != nil {
		return groksession.SessionData{}, groksession.MapOptions{}, err
	}
	for _, ref := range refs {
		if ref.ID != session.ID || ref.SourcePath != session.SourcePath {
			continue
		}
		data, _, err := store.Read(ref)
		if err != nil {
			return groksession.SessionData{}, groksession.MapOptions{}, err
		}
		return data, groksession.SyncedMapOptions(ref.ID, groksession.DefaultStatePath(), groksession.SystemStatePath()), nil
	}
	return groksession.SessionData{}, groksession.MapOptions{}, errSessionGone(session)
}

func grokEvents(mapped []groksession.MappedEvent) []schema.Event {
	events := make([]schema.Event, 0, len(mapped))
	for _, m := range mapped {
		events = append(events, m.Event)
	}
	return events
}

// grokWorkingDirectory is where the session ran. The store names its group directory by the
// URL-encoded working directory, but a path too long for one directory name becomes a slug, so the
// session's prompt_context.json, which records the directory itself, is preferred, as the sync's
// own read does.
func grokWorkingDirectory(ref groksession.SessionRef) string {
	data, err := os.ReadFile(filepath.Join(ref.SourcePath, "prompt_context.json"))
	if err == nil {
		var prompt groksession.PromptContext
		if json.Unmarshal(data, &prompt) == nil && strings.TrimSpace(prompt.WorkingDirectory) != "" {
			return prompt.WorkingDirectory
		}
	}
	return ref.Workspace
}

// readGrokFirstPrompt returns the first thing a person typed in a Grok chat history.
func readGrokFirstPrompt(path string) string {
	var prompt string
	scanHead(path, func(line []byte) bool {
		var msg struct {
			Type            string          `json:"type"`
			Content         json.RawMessage `json:"content"`
			SyntheticReason string          `json:"synthetic_reason"`
		}
		if json.Unmarshal(line, &msg) != nil || msg.Type != "user" || msg.SyntheticReason != "" {
			return false
		}
		prompt = piContentText(msg.Content)
		return prompt != ""
	})
	return prompt
}
