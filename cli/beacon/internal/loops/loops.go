// Package loops detects repeated failures in recorded agent activity.
package loops

import (
	"time"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/threatrules"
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
	recent []attempt
	active bool
	last   int
}

// Detect reads reports in append order for action identity, then considers the
// observed results in event order. A command's result is one attempt, not one
// attempt per capture path that reported it.
func Detect(reports []asymptoteobserve.Event, since time.Time) []Finding {
	var results []asymptoteobserve.Event
	for _, action := range asymptoteobserve.Project(reports) {
		for _, report := range action.Reports {
			if commandResult(report) {
				results = append(results, report)
				break
			}
		}
	}
	for _, report := range reports {
		if fileEdit(report) && report.Session != nil && report.Session.ID != "" {
			results = append(results, report)
		}
	}
	threatrules.SortEvents(results)
	streaks := make(map[commandKey]*streak)
	progress := make(map[sessionKey]edits)
	findings := []Finding{}
	for i, result := range results {
		pos := i + 1
		at, err := asymptoteobserve.ParseTimestamp(result.Timestamp)
		if err != nil || at.Before(since) {
			continue
		}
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
		if s == nil || progress[scope].second > s.last {
			s = &streak{}
			streaks[key] = s
		}
		s.last = pos
		for len(s.recent) > 0 && at.Sub(s.recent[0].at) > failureWindow {
			s.recent = s.recent[1:]
		}
		s.active = s.active && len(s.recent) >= failureThreshold-1
		s.recent = append(s.recent, attempt{at: at, id: result.Event.ID})
		if len(s.recent) < failureThreshold {
			continue
		}
		if !s.active {
			finding := Finding{SessionID: key.session, Command: result.Command.Command, Directory: key.directory, Count: len(s.recent), Start: s.recent[0].at, End: at}
			for _, previous := range s.recent {
				finding.EventIDs = append(finding.EventIDs, previous.id)
			}
			findings = append(findings, finding)
			s.active = true
		}
		s.recent = s.recent[1:]
	}
	return findings
}

func fileEdit(e asymptoteobserve.Event) bool {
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

func commandResult(e asymptoteobserve.Event) bool {
	return e.Event.ID != "" && e.Session != nil && e.Session.ID != "" && e.Session.WorkingDirectory != "" &&
		e.Command != nil && e.Command.Command != "" && e.Command.ExitCode != nil
}
