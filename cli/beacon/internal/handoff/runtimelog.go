package handoff

import (
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/dashboard"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// LogSession reads a session back from Beacon's runtime log, for a session whose runtime no longer
// has it (a deleted transcript, another machine's log). It works for any runtime Beacon captured,
// but the log keeps less of each step than the runtime's own store. Each event is one prompt, or
// one phase of a tool call or an approval, with what every capture path reported of it merged
// (dashboard.ReadSessionDetail): the hook's prompt text when the export's copy was written first
// without it, a command's exit code beside its duration.
//
// id is the full session id or, as with Find, a unique prefix of at least MinPrefixLength
// characters. harness, when set, limits a prefix to that runtime's sessions. found is false when
// the log has no such session; an id or prefix naming several returns an *AmbiguousError.
func LogSession(logPath, id, harness string) (session Session, events []schema.Event, found bool, err error) {
	session, detail, found, err := logSessionDetail(logPath, id, harness)
	if !found || err != nil {
		return Session{}, nil, found, err
	}
	events = make([]schema.Event, 0, len(detail.Events))
	for _, record := range detail.Events {
		events = append(events, record.Event)
	}
	return session, events, true, nil
}

// LogSessionReports is LogSession with every capture path's report of the session's events, in
// the order they were written: what a share bundle groups and merges into those events
// (asymptoteobserve.BuildShareBundle), each under the id of the report written first.
func LogSessionReports(logPath, id, harness string) (session Session, reports []schema.Event, found bool, err error) {
	session, detail, found, err := logSessionDetail(logPath, id, harness)
	if !found || err != nil {
		return Session{}, nil, found, err
	}
	return session, detail.Reports, true, nil
}

// logSessionDetail is the session id or prefix names in the log, as LogSession resolves it.
func logSessionDetail(logPath, id, harness string) (Session, dashboard.SessionDetail, bool, error) {
	detail, found, err := dashboard.ReadSessionDetail(logPath, id)
	if err != nil {
		return Session{}, dashboard.SessionDetail{}, false, err
	}
	if !found {
		full, err := logSessionForPrefix(logPath, id, harness)
		if err != nil || full == "" {
			return Session{}, dashboard.SessionDetail{}, false, err
		}
		if detail, found, err = dashboard.ReadSessionDetail(logPath, full); err != nil || !found {
			return Session{}, dashboard.SessionDetail{}, false, err
		}
	}
	session := Session{
		ID: detail.Session.ID,
		// Older log rows carry a runtime's raw name ("claude", "devin"); every comparison uses the
		// canonical one.
		Harness:   logHarness(asymptoteobserve.NormalizeHarnessName(detail.Session.Harness)),
		Directory: detail.Session.WorkingDir,
		Branch:    detail.Session.Branch,
	}
	if last, err := time.Parse(time.RFC3339Nano, detail.Session.LastEventAt); err == nil {
		session.UpdatedAt = last.UTC()
	}
	return session, detail, true, nil
}

// logSessionForPrefix returns the one session id in the log that starts with prefix, "" when none
// does or the prefix is too short to search by.
func logSessionForPrefix(logPath, prefix, harness string) (string, error) {
	if len(prefix) < MinPrefixLength {
		return "", nil
	}
	matches := map[string]string{}
	var order []string
	err := dashboard.StreamReports(logPath, func(event schema.Event) error {
		if event.Session == nil || !strings.HasPrefix(event.Session.ID, prefix) {
			return nil
		}
		name := logHarness(asymptoteobserve.EventHarness(&event))
		if harness != "" && name != harness {
			return nil
		}
		if _, seen := matches[event.Session.ID]; !seen {
			matches[event.Session.ID] = name
			order = append(order, event.Session.ID)
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	switch len(order) {
	case 0:
		return "", nil
	case 1:
		return order[0], nil
	}
	candidates := make([]Session, 0, len(order))
	for _, id := range order {
		candidates = append(candidates, Session{ID: id, Harness: matches[id]})
	}
	return "", &AmbiguousError{ID: prefix, Candidates: candidates}
}

// promptedSession is a session LogSessions lists while it reads the log, with the first prompt it
// is titled by.
type promptedSession struct {
	Session
	prompt asymptoteobserve.FirstPrompt
}

// LogSessions lists the sessions in Beacon's runtime log, newest first, narrowed by filter the way
// List narrows a store listing: a runtime, a directory the session ran in or below, and a limit. It
// is how a runtime whose store Beacon does not read, or a session its store no longer has, is found
// by directory. Title is the session's first prompt (asymptoteobserve.FirstPrompt), cut to one
// line. Every capture path's report is read, so a title, a directory or a branch only one path
// recorded is found. What only Beacon writes (asymptoteobserve.IsBeaconOnlyAction: sharing a
// session, linking it to a commit, its own notices) is stamped when Beacon wrote it, so it is
// skipped: counting it would move an old session to the top of "most recent" the moment it is
// shared.
func LogSessions(logPath string, filter Filter) ([]Session, error) {
	byKey := map[string]*promptedSession{}
	var order []string
	err := dashboard.StreamReports(logPath, func(event schema.Event) error {
		if event.Session == nil || strings.TrimSpace(event.Session.ID) == "" || asymptoteobserve.IsBeaconOnlyAction(event.Event.Action) {
			return nil
		}
		name := logHarness(asymptoteobserve.EventHarness(&event))
		if name == "" || (filter.Harness != "" && name != filter.Harness) {
			return nil
		}
		key := name + "\x00" + event.Session.ID
		session := byKey[key]
		if session == nil {
			session = &promptedSession{Session: Session{Harness: name, ID: event.Session.ID, FromLog: true}}
			byKey[key] = session
			order = append(order, key)
		}
		if session.Directory == "" {
			session.Directory = event.Session.WorkingDirectory
		}
		if session.Branch == "" {
			session.Branch = strings.TrimSpace(event.Branch)
		}
		session.prompt.Observe(event)
		if ts, err := asymptoteobserve.ParseTimestamp(event.Timestamp); err == nil && ts.After(session.UpdatedAt) {
			session.UpdatedAt = ts.UTC()
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	var sessions []Session
	for _, key := range order {
		session := byKey[key]
		if session.prompt.Text != "" {
			session.Title = oneLine(session.prompt.Text)
		}
		sessions = append(sessions, session.Session)
	}
	return filterSessions(sessions, filter), nil
}
