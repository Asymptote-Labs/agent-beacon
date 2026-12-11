package dashboard

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/writer"
)

// The dashboard and everything built on it (token usage, sessions, traces, beacon memory, handoff,
// the MCP activity tools) read the local view of the runtime log: the live file and the newest
// writer.LocalViewArchives archives, not every archive forwarding keeps. Each reader runs here
// against a log holding all of those archives, one session to a file, and must see exactly the
// sessions of the view. The local history store is the durable record and reads them all.
func TestDashboardReadersReadOnlyTheLocalView(t *testing.T) {
	path := filepath.Join(t.TempDir(), "logs", "runtime.jsonl")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	session := func(archive int) string { return fmt.Sprintf("archive-%d", archive) }
	base := time.Date(2026, 6, 11, 10, 0, 0, 0, time.UTC)
	for archive, p := range writer.RetainedLogPaths(path) {
		at := base.Add(time.Duration(writer.DefaultRotateArchives-archive) * time.Minute).Format(time.RFC3339)
		writeTestLog(t, p, marshalEvents(t, recurringTestEvent(at, session(archive), "prompt "+session(archive), "cursor", "repo-a", "dev"))...)
	}
	var want, retained []string
	for archive := range writer.DefaultRotateArchives + 1 {
		if archive <= writer.LocalViewArchives {
			want = append(want, session(archive))
		}
		retained = append(retained, session(archive))
	}
	slices.Sort(want)
	slices.Sort(retained)

	sessionsOf := func(events []schema.Event) []string {
		var ids []string
		for _, event := range events {
			ids = append(ids, event.Session.ID)
		}
		return ids
	}
	traceList := func(t *testing.T) []string {
		result, err := ReadTraceList(path, TraceQuery{Limit: maxEventLimit})
		if err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, trace := range result.Traces {
			ids = append(ids, strings.TrimPrefix(trace.ID, "session:cursor:"))
		}
		return ids
	}
	for name, read := range map[string]func(t *testing.T) []string{
		"ReadEvents": func(t *testing.T) []string {
			result, err := ReadEvents(path, EventQuery{NoLimit: true})
			if err != nil {
				t.Fatal(err)
			}
			var events []schema.Event
			for _, record := range result.Events {
				events = append(events, record.Event)
			}
			return sessionsOf(events)
		},
		"StreamReports": func(t *testing.T) []string {
			var events []schema.Event
			if err := StreamReports(path, func(event schema.Event) error {
				events = append(events, event)
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			return sessionsOf(events)
		},
		"ReadTokenEventsAppendOrder": func(t *testing.T) []string {
			events, _, err := ReadTokenEventsAppendOrder(path, EventQuery{NoLimit: true})
			if err != nil {
				t.Fatal(err)
			}
			return sessionsOf(events)
		},
		"ReadSessions": func(t *testing.T) []string {
			result, err := ReadSessions(path, EventQuery{Limit: maxEventLimit})
			if err != nil {
				t.Fatal(err)
			}
			var ids []string
			for _, s := range result.Sessions {
				ids = append(ids, s.ID)
			}
			return ids
		},
		"ReadTraceList from the log": func(t *testing.T) []string {
			withoutHistory(t)
			return traceList(t)
		},
	} {
		t.Run(name, func(t *testing.T) {
			got := read(t)
			slices.Sort(got)
			if !slices.Equal(got, want) {
				t.Fatalf("read sessions %v, want those of the local view %v", got, want)
			}
		})
	}

	t.Run("the local history", func(t *testing.T) {
		withHistory(t)
		optIn(t, path)
		got := traceList(t)
		slices.Sort(got)
		if !slices.Equal(got, retained) {
			t.Fatalf("the history holds sessions %v, want every one the rotation keeps %v", got, retained)
		}
	})

	for archive, found := range map[int]bool{writer.LocalViewArchives: true, writer.LocalViewArchives + 1: false} {
		id := fmt.Sprintf("archive-%d-line-1", archive)
		if _, ok, err := FindEvent(path, id); err != nil || ok != found {
			t.Fatalf("FindEvent(%s) found=%v err=%v, want found=%v", id, ok, err, found)
		}
	}
}
