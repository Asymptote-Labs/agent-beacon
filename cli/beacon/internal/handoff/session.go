// Package handoff finds agent sessions on this machine so they can be picked up again, in the same
// runtime or a different one.
//
// A handoff prefers the runtime's own session store, supplementing it with Beacon's runtime log
// when a session is no longer in its store or its runtime has no store reader. The store is what
// the runtime itself resumes from, and it keeps content that the log truncates. Every read is local
// and read-only.
package handoff

import (
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Session is one resumable agent session as its runtime recorded it.
type Session struct {
	Harness    string `json:"harness"`
	ID         string `json:"id"`
	Title      string `json:"title,omitempty"`
	Directory  string `json:"directory,omitempty"`
	Branch     string `json:"branch,omitempty"`
	SourcePath string `json:"source_path,omitempty"`
	// Store names which of a runtime's stores holds the session when it has more than one, such as
	// Cline's CLI sessions and its older task history.
	Store string `json:"store,omitempty"`
	// Key is the name the runtime's CLI reopens the session by when that is not its id: an OpenClaw
	// Gateway session key. Empty when the store does not say.
	Key       string    `json:"key,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`
	// Subagent marks a child session a runtime spawned for delegated work. Those are listed only on
	// request, because resuming one resumes a fragment of the parent's task.
	Subagent bool   `json:"subagent,omitempty"`
	ParentID string `json:"parent_id,omitempty"`
	// FromLog identifies a session absent from its runtime store, for log-backed readers.
	FromLog bool `json:"-"`
	// readTitle, when set, reads a title the source did not read while listing because it costs a
	// read of the session's own file (an unnamed Codex thread's first prompt). It is read only for
	// a session that a query is matched against or that a listing returns (resolveTitle).
	readTitle func() string
}

// resolveTitle reads a title the source left for later.
func (s *Session) resolveTitle() {
	if s.readTitle != nil {
		s.Title = s.readTitle()
		s.readTitle = nil
	}
}

// resolveTitles reads the titles left for later of the sessions a listing returns.
func resolveTitles(sessions []Session) []Session {
	for i := range sessions {
		sessions[i].resolveTitle()
	}
	return sessions
}

// Source lists the sessions one runtime has stored locally.
type Source interface {
	Harness() string
	List() ([]Session, error)
}

// Filter narrows a session listing. The zero value lists every top-level session.
type Filter struct {
	Harness          string
	Directory        string
	Since            time.Time
	Query            string
	IncludeSubagents bool
	// PromptlessLogSubagents has ListWithLog take a session only the runtime log has, and that has
	// no recorded prompt, for a subagent: a child runtime the log names no parent for. `handoff
	// list` sets it so such children stay behind --subagents. Share does not, because a promptless
	// log session (its prompt rotated away, or recorded before Beacon was installed) can still be
	// the one an agent is working in, and dropping it would let an older session stand in for it.
	PromptlessLogSubagents bool
	Limit                  int
	// SkipTitles leaves a title the source reads on demand (a Codex preview) unread, for a caller
	// that never shows the sessions it gets back.
	SkipTitles bool
}

// SourceError reports a runtime whose store could not be read. The other runtimes still list.
type SourceError struct {
	Harness string
	Err     error
}

func (e *SourceError) Error() string { return fmt.Sprintf("%s: %v", e.Harness, e.Err) }
func (e *SourceError) Unwrap() error { return e.Err }

// List returns the sessions every source has stored, newest first. A source that fails is reported
// in the returned error while the sessions from the others are still returned. A title that costs a
// read of the session's own file is read only to match a query; ListWithLog and Find, which return
// sessions to show, read it for each session they return.
func List(sources []Source, filter Filter) ([]Session, error) {
	sessions, unreadable := listSessions(sources, filter)
	errs := make([]error, 0, len(unreadable))
	for _, err := range unreadable {
		errs = append(errs, err)
	}
	return sessions, errors.Join(errs...)
}

func listSessions(sources []Source, filter Filter) ([]Session, []*SourceError) {
	var sessions []Session
	var errs []*SourceError
	for _, source := range sources {
		if filter.Harness != "" && source.Harness() != filter.Harness {
			continue
		}
		found, err := source.List()
		if err != nil {
			errs = append(errs, &SourceError{Harness: source.Harness(), Err: err})
		}
		sessions = append(sessions, found...)
	}
	return filterSessions(sessions, filter), errs
}

// filterSessions applies the shared listing contract after all sources are collected.
func filterSessions(found []Session, filter Filter) []Session {
	var sessions []Session
	within := directoryMatcher(filter.Directory)
	query := strings.ToLower(filter.Query)
	for _, session := range found {
		if session.ID == "" || (filter.Harness != "" && session.Harness != filter.Harness) || (session.Subagent && !filter.IncludeSubagents) {
			continue
		}
		if filter.Directory != "" && !within(session.Directory) {
			continue
		}
		if !filter.Since.IsZero() && session.UpdatedAt.Before(filter.Since) {
			continue
		}
		if query != "" && !strings.Contains(strings.ToLower(session.Directory), query) {
			// The directory is checked first: a title left for later costs a read of the session file.
			session.resolveTitle()
			if !strings.Contains(strings.ToLower(session.Title), query) {
				continue
			}
		}
		sessions = append(sessions, session)
	}
	sort.SliceStable(sessions, func(i, j int) bool {
		if !sessions[i].UpdatedAt.Equal(sessions[j].UpdatedAt) {
			return sessions[i].UpdatedAt.After(sessions[j].UpdatedAt)
		}
		if sessions[i].Harness != sessions[j].Harness {
			return sessions[i].Harness < sessions[j].Harness
		}
		return sessions[i].ID < sessions[j].ID
	})
	if filter.Limit > 0 && len(sessions) > filter.Limit {
		sessions = sessions[:filter.Limit]
	}
	return sessions
}

// MinPrefixLength is the shortest session id prefix Find accepts, so a stray short argument cannot
// silently pick one of many sessions.
const MinPrefixLength = 6

// ErrNotFound reports that no stored session has the requested id.
var ErrNotFound = errors.New("session not found")

// NotFoundError is the ErrNotFound Find returns. Unreadable names the stores that could not be
// searched, so a caller does not mistake "this store could not be read" for "this store does not
// have the session".
type NotFoundError struct {
	ID         string
	Unreadable []*SourceError
}

func (e *NotFoundError) Error() string {
	if len(e.Unreadable) == 0 {
		return fmt.Sprintf("%v: %s", ErrNotFound, e.ID)
	}
	parts := make([]string, 0, len(e.Unreadable))
	for _, err := range e.Unreadable {
		parts = append(parts, err.Error())
	}
	return fmt.Sprintf("%v: %s (some session stores could not be read: %s)", ErrNotFound, e.ID, strings.Join(parts, "; "))
}

func (e *NotFoundError) Is(target error) bool { return target == ErrNotFound }

// UnreadableStore returns the error for harness's store when it could not be read.
func (e *NotFoundError) UnreadableStore(harness string) *SourceError {
	for _, err := range e.Unreadable {
		if err.Harness == harness {
			return err
		}
	}
	return nil
}

// AmbiguousError reports an id or prefix that names more than one stored session.
type AmbiguousError struct {
	ID         string
	Candidates []Session
}

func (e *AmbiguousError) Error() string {
	names := make([]string, 0, len(e.Candidates))
	for _, candidate := range e.Candidates {
		names = append(names, candidate.Harness+" "+candidate.ID)
	}
	return fmt.Sprintf("session %q matches %d sessions (%s); pass the full id or --harness", e.ID, len(e.Candidates), strings.Join(names, ", "))
}

// Find returns the one session whose id is id, or, failing an exact match, the one session whose id
// starts with id. Subagent sessions are searched too, since naming one explicitly is deliberate.
func Find(sources []Source, harness, id string) (Session, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return Session{}, errors.New("session id is required")
	}
	sessions, unreadable := listSessions(sources, Filter{Harness: harness, IncludeSubagents: true})
	var exact, prefixed []Session
	for _, session := range sessions {
		switch {
		case session.ID == id:
			exact = append(exact, session)
		case len(id) >= MinPrefixLength && strings.HasPrefix(session.ID, id):
			prefixed = append(prefixed, session)
		}
	}
	matches := exact
	if len(matches) == 0 {
		matches = prefixed
	}
	resolveTitles(matches)
	switch len(matches) {
	case 1:
		return matches[0], nil
	case 0:
		return Session{}, &NotFoundError{ID: id, Unreadable: unreadable}
	default:
		return Session{}, &AmbiguousError{ID: id, Candidates: matches}
	}
}

// directoryMatcher returns a test for whether a session directory is root or below it. A runtime
// records the directory it resolved, and a shell reports the one the user typed: on macOS /var and
// /tmp are symlinks into /private, Windows has short 8.3 names, and home directories are often
// symlinked. When the paths do not match as written, both are compared with symlinks resolved.
func directoryMatcher(root string) func(dir string) bool {
	if root == "" {
		return func(string) bool { return true }
	}
	resolvedRoot := resolveExisting(root)
	return func(dir string) bool {
		if dir == "" {
			return false
		}
		if withinDirectory(dir, root) {
			return true
		}
		if resolvedRoot == "" {
			return false
		}
		if withinDirectory(dir, resolvedRoot) {
			return true
		}
		resolved := resolveExisting(dir)
		return resolved != "" && withinDirectory(resolved, resolvedRoot)
	}
}

// DirectoryWithin reports whether dir is root or below it, compared the way session listings
// compare directories (directoryMatcher): as written, then with symlinks resolved.
func DirectoryWithin(dir, root string) bool {
	return root != "" && directoryMatcher(root)(dir)
}

// SameDirectory reports whether a and b name the same directory, compared as DirectoryWithin
// compares them.
func SameDirectory(a, b string) bool {
	return DirectoryWithin(a, b) && DirectoryWithin(b, a)
}

// resolveExisting resolves the symlinks in path. A path that no longer exists (a deleted project
// directory) resolves through its nearest existing ancestor, with the rest rejoined as written.
func resolveExisting(path string) string {
	path = filepath.Clean(path)
	var rest []string
	for {
		if resolved, err := filepath.EvalSymlinks(path); err == nil {
			return filepath.Join(append([]string{resolved}, rest...)...)
		}
		parent := filepath.Dir(path)
		if parent == path {
			return ""
		}
		rest = append([]string{filepath.Base(path)}, rest...)
		path = parent
	}
}

// withinDirectory reports whether dir is root or below it, comparing the paths as written.
func withinDirectory(dir, root string) bool {
	if dir == "" {
		return false
	}
	dir = filepath.Clean(dir)
	root = filepath.Clean(root)
	if dir == root {
		return true
	}
	rel, err := filepath.Rel(root, dir)
	return err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
