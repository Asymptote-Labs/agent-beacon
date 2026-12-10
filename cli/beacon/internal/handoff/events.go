package handoff

import (
	"fmt"
	"sort"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/claudesession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/clinesession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/codexsession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/opencodesession"
)

// EventSource is a Source that can also read one session back as endpoint events, through the
// same mapper its `beacon endpoint <runtime> sync` backfill uses.
type EventSource interface {
	Source
	Events(Session) ([]schema.Event, error)
}

// Events reads a session's events from the source for its runtime.
func Events(sources []Source, session Session) ([]schema.Event, error) {
	for _, source := range sources {
		if source.Harness() != session.Harness {
			continue
		}
		reader, ok := source.(EventSource)
		if !ok {
			return nil, fmt.Errorf("%s sessions cannot be read back", session.Harness)
		}
		return reader.Events(session)
	}
	return nil, fmt.Errorf("no session store for %s", session.Harness)
}

// BriefEventSource is an EventSource whose Events holds back records a later read will have whole
// -- a reply still streaming, a turn not yet over -- so that every read names its events the same
// way. BriefEvents reads the session once, as it stands, for a brief.
type BriefEventSource interface {
	EventSource
	BriefEvents(Session) ([]schema.Event, error)
}

// BriefEvents reads a session's events for a brief: as it stands, with nothing held back for a
// later read (BriefEventSource), and otherwise as Events does.
func BriefEvents(sources []Source, session Session) ([]schema.Event, error) {
	for _, source := range sources {
		if source.Harness() != session.Harness {
			continue
		}
		if reader, ok := source.(BriefEventSource); ok {
			return reader.BriefEvents(session)
		}
		break
	}
	return Events(sources, session)
}

// AlternateEventSource is an EventSource whose runtime's sessions Beacon has read in two ways, so
// a session's events carry one of two sets of ids depending on which Beacon read it. AlternateEvents
// reads the session the way Events does not; ok is false for a session read only one way.
type AlternateEventSource interface {
	EventSource
	AlternateEvents(Session) (events []schema.Event, ok bool, err error)
}

// AlternateEvents reads a session's events the other way its runtime's source can
// (AlternateEventSource); ok is false when it has no other.
func AlternateEvents(sources []Source, session Session) ([]schema.Event, bool, error) {
	for _, source := range sources {
		if source.Harness() != session.Harness {
			continue
		}
		if reader, ok := source.(AlternateEventSource); ok {
			return reader.AlternateEvents(session)
		}
		return nil, false, nil
	}
	return nil, false, nil
}

func errSessionGone(session Session) error {
	return fmt.Errorf("%w: %s session %s is no longer in its store", ErrNotFound, session.Harness, session.ID)
}

func (s *claudeSource) Events(session Session) ([]schema.Event, error) {
	store, err := s.store()
	if err != nil {
		return nil, err
	}
	refs, err := store.List()
	if err != nil {
		return nil, err
	}
	for _, ref := range refs {
		if ref.ID != session.ID || ref.Path != session.SourcePath {
			continue
		}
		records, _, err := store.Read(ref)
		if err != nil {
			return nil, err
		}
		return claudeEvents(claudesession.MapSession(ref, records, claudesession.MapOptions{})), nil
	}
	return nil, errSessionGone(session)
}

func claudeEvents(mapped []claudesession.MappedEvent) []schema.Event {
	events := make([]schema.Event, 0, len(mapped))
	for _, m := range mapped {
		events = append(events, m.Event)
	}
	return events
}

// Events reads every rollout file of the thread, ordering mapped activity by
// durable event timestamps so touching an older file cannot invert its turns.
func (s *codexSource) Events(session Session) ([]schema.Event, error) {
	store, err := s.store()
	if err != nil {
		return nil, err
	}
	refs, err := store.List()
	if err != nil {
		return nil, err
	}
	var thread []codexsession.SessionRef
	for _, ref := range refs {
		if ref.ID == session.ID {
			thread = append(thread, ref)
		}
	}
	if len(thread) == 0 {
		return nil, errSessionGone(session)
	}
	sort.SliceStable(thread, func(i, j int) bool { return thread[i].ModTimeUnixMS < thread[j].ModTimeUnixMS })
	var events []schema.Event
	for _, ref := range thread {
		records, _, err := store.Read(ref)
		if err != nil {
			return nil, err
		}
		for _, m := range codexsession.MapSession(ref, records, codexsession.MapOptions{}) {
			events = append(events, m.Event)
		}
	}
	// The mapper renders every timestamp in fixed-width UTC form, making its
	// byte order chronological. Keep source order for simultaneous activity.
	sort.SliceStable(events, func(i, j int) bool { return events[i].Timestamp < events[j].Timestamp })
	// Resumed rollouts repeat session_meta. Keep only the earliest mapped start
	// after sorting, rather than choosing it by the file's modification time.
	out := events[:0]
	started := false
	for _, event := range events {
		if event.Event.Action == "session.started" {
			if started {
				continue
			}
			started = true
		}
		out = append(out, event)
	}
	return out, nil
}

func (s *openCodeSource) Events(session Session) ([]schema.Event, error) {
	store, err := s.store()
	if err != nil {
		return nil, err
	}
	refs, listErr := store.List()
	for _, ref := range refs {
		if ref.ID != session.ID {
			continue
		}
		records, err := store.Read(ref)
		if err != nil {
			return nil, err
		}
		mapped := opencodesession.MapTrace(ref, records, opencodesession.MapOptions{})
		events := make([]schema.Event, 0, len(mapped))
		for _, m := range mapped {
			events = append(events, m.Event)
		}
		return events, nil
	}
	if listErr != nil {
		return nil, listErr
	}
	return nil, errSessionGone(session)
}

// Events reads one Kilo session back for a brief or a share, as openCodeSource.Events does, with
// Kilo's own harness name and raw namespace.
func (s *kiloSource) Events(session Session) ([]schema.Event, error) {
	store, err := s.store()
	if err != nil {
		return nil, err
	}
	refs, listErr := store.List()
	for _, ref := range refs {
		if ref.ID != session.ID {
			continue
		}
		records, err := store.Read(ref)
		if err != nil {
			return nil, err
		}
		mapped := opencodesession.MapTrace(ref, records, opencodesession.MapOptions{Harness: opencodesession.HarnessKilo})
		events := make([]schema.Event, 0, len(mapped))
		for _, m := range mapped {
			events = append(events, m.Event)
		}
		return events, nil
	}
	if listErr != nil {
		return nil, listErr
	}
	return nil, errSessionGone(session)
}

func (s *clineSource) Events(session Session) ([]schema.Event, error) {
	store, err := s.store()
	if err != nil {
		return nil, err
	}
	refs, err := store.List()
	if err != nil {
		return nil, err
	}
	for _, ref := range refs {
		if ref.ID != session.ID || ref.Kind != session.Store {
			continue
		}
		records, err := store.Read(ref)
		if err != nil {
			return nil, err
		}
		mapped := clinesession.MapTrace(ref, records, clinesession.MapOptions{})
		events := make([]schema.Event, 0, len(mapped))
		for _, m := range mapped {
			events = append(events, m.Event)
		}
		return events, nil
	}
	return nil, errSessionGone(session)
}
