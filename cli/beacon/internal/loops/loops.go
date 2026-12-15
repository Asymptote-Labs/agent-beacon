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

type commandKey struct {
	session, harness, host, user, directory, command string
}

type attempt struct {
	at time.Time
	id string
}

type streak struct {
	recent []attempt
	active bool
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
	threatrules.SortEvents(results)
	streaks := make(map[commandKey]*streak)
	findings := []Finding{}
	for _, result := range results {
		at, err := asymptoteobserve.ParseTimestamp(result.Timestamp)
		if err != nil || at.Before(since) {
			continue
		}
		session := result.Session
		key := commandKey{session: session.ID, harness: result.Harness.Name, host: result.Endpoint.Hostname, user: result.User.Name, directory: session.WorkingDirectory, command: result.Command.Command}
		if *result.Command.ExitCode == 0 {
			delete(streaks, key)
			continue
		}
		s := streaks[key]
		if s == nil {
			s = &streak{}
			streaks[key] = s
		}
		for len(s.recent) > 0 && at.Sub(s.recent[0].at) > failureWindow {
			s.recent = s.recent[1:]
		}
		s.active = s.active && len(s.recent) >= failureThreshold-1
		s.recent = append(s.recent, attempt{at: at, id: result.Event.ID})
		if len(s.recent) < failureThreshold {
			continue
		}
		if !s.active {
			finding := Finding{SessionID: key.session, Command: key.command, Directory: key.directory, Count: len(s.recent), Start: s.recent[0].at, End: at}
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

func commandResult(e asymptoteobserve.Event) bool {
	return e.Event.ID != "" && e.Session != nil && e.Session.ID != "" && e.Session.WorkingDirectory != "" &&
		e.Command != nil && e.Command.Command != "" && e.Command.ExitCode != nil
}
