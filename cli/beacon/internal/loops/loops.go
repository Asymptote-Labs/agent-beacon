// Package loops detects repeated failures in recorded agent activity.
package loops

import (
	"slices"
	"time"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

const (
	// Three attempts distinguish a repeat from a single retry. The short window
	// keeps failures from separate rounds of work from adding up over a day.
	failureThreshold = 3
	failureWindow    = 10 * time.Minute
)

// Finding cites the recorded attempts that first crossed the threshold.
type Finding struct {
	SessionID string    `json:"session_id"`
	Command   string    `json:"command"`
	Directory string    `json:"working_directory"`
	Count     int       `json:"count"`
	EventIDs  []string  `json:"event_ids"`
	Start     time.Time `json:"start"`
	End       time.Time `json:"end"`
}

type sessionKey struct {
	session, harness, host, user string
}

type commandKey struct {
	sessionKey
	directory string
	command   commandIdentity
}

// Keep the two most recently edited distinct paths' positions. One file can
// be incidental; two different recorded edits between attempts reset a streak.
// Positions let every command in a session share this progress signal.
type edits struct {
	latestPath     string
	latest, second int
}

type attempt struct {
	at time.Time
	id string
}

type streak struct {
	recent [failureThreshold - 1]attempt
	count  int
	active bool
	last   int
}

// recordFailure moves the streak from collecting evidence to active when the
// threshold is first met. An active streak stays quiet until it falls below
// the threshold. Only the attempts that could contribute to the next trigger
// are retained.
func (s *streak) recordFailure(next attempt, position int) ([failureThreshold]attempt, bool) {
	s.last = position
	expired := 0
	for expired < s.count && next.at.Sub(s.recent[expired].at) > failureWindow {
		expired++
	}
	remaining := copy(s.recent[:], s.recent[expired:s.count])
	clear(s.recent[remaining:])
	s.count = remaining
	if s.count < len(s.recent) {
		s.active = false
		s.recent[s.count] = next
		s.count++
		return [failureThreshold]attempt{}, false
	}
	var evidence [failureThreshold]attempt
	triggered := !s.active
	if triggered {
		copy(evidence[:], s.recent[:])
		evidence[len(evidence)-1] = next
	}
	copy(s.recent[:], s.recent[1:])
	s.recent[len(s.recent)-1] = next
	s.active = true
	return evidence, triggered
}

type timelineEntry struct {
	order asymptoteobserve.OrderKey
	at    time.Time
}

// collectTimeline retains positions into the input instead of merging or
// copying events. All reports still go through the same action grouper, in
// append order, so invocation reports can distinguish reused call IDs.
func collectTimeline(reports []asymptoteobserve.Event, since time.Time) []timelineEntry {
	grouper := asymptoteobserve.NewActionGrouper()
	counted := make(map[string]struct{})
	var entries []timelineEntry
	for i := range reports {
		report := &reports[i]
		actionID, _ := grouper.Add(*report)
		if report.Session == nil || report.Session.ID == "" {
			continue
		}
		if !fileEdit(report) {
			if !commandResult(report) {
				continue
			}
			if _, ok := counted[actionID]; ok {
				continue
			}
			counted[actionID] = struct{}{}
		}
		at, err := asymptoteobserve.ParseTimestamp(report.Timestamp)
		if err != nil || at.IsZero() || at.Before(since) {
			continue
		}
		entries = append(entries, timelineEntry{
			order: asymptoteobserve.OrderKey{Time: asymptoteobserve.OrderTime(at), Sequence: report.Sequence, Position: int64(i)},
			at:    at,
		})
	}
	slices.SortFunc(entries, func(a, b timelineEntry) int { return a.order.Compare(b.order) })
	return entries
}

// Detect reads reports in append order for action identity, then considers the
// observed results in event order. A command's result is one attempt, not one
// attempt per capture path that reported it.
func Detect(reports []asymptoteobserve.Event, since time.Time) []Finding {
	timeline := collectTimeline(reports, since)
	streaks := make(map[commandKey]streak)
	progress := make(map[sessionKey]edits)
	findings := []Finding{}
	for i, entry := range timeline {
		pos := i + 1
		result := &reports[entry.order.Position]
		scope := sessionKey{session: result.Session.ID, harness: asymptoteobserve.NormalizeHarnessName(result.Harness.Name), host: result.Endpoint.Hostname, user: result.User.Name}
		if fileEdit(result) {
			p := progress[scope]
			if result.File.Path != p.latestPath {
				p.second = p.latest
				p.latestPath = result.File.Path
			}
			p.latest = pos
			progress[scope] = p
			continue
		}
		key := commandKey{sessionKey: scope, directory: result.Session.WorkingDirectory, command: identifyCommand(result.Command.Command)}
		if *result.Command.ExitCode == 0 {
			delete(streaks, key)
			continue
		}
		s := streaks[key]
		if progress[scope].second > s.last {
			s = streak{}
		}
		evidence, triggered := s.recordFailure(attempt{at: entry.at, id: result.Event.ID}, pos)
		streaks[key] = s
		if !triggered {
			continue
		}
		ids := make([]string, 0, len(evidence))
		for _, failed := range evidence {
			ids = append(ids, failed.id)
		}
		findings = append(findings, Finding{
			SessionID: key.session, Command: result.Command.Command, Directory: key.directory,
			Count: len(ids), EventIDs: ids, Start: evidence[0].at, End: entry.at,
		})
	}
	return findings
}

func fileEdit(e *asymptoteobserve.Event) bool {
	if e.File == nil || e.File.Path == "" {
		return false
	}
	switch e.Event.Action {
	case "file.modified", "file.created", "file.deleted":
		return true
	default:
		return false
	}
}

func commandResult(e *asymptoteobserve.Event) bool {
	return e.Event.ID != "" && e.Session.WorkingDirectory != "" &&
		e.Command != nil && e.Command.Command != "" && e.Command.ExitCode != nil
}
