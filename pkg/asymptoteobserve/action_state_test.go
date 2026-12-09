package asymptoteobserve

import (
	"encoding/json"
	"testing"
)

// jsonPhaseState keeps every value as JSON, as a store does: a read returns what the last write
// encoded, so a value the projector changed without setting it again is lost.
type jsonPhaseState struct{ values map[string][]byte }

func (s *jsonPhaseState) get(kind, key string, v any) bool {
	data, ok := s.values[kind+"\x00"+key]
	if ok {
		if err := json.Unmarshal(data, v); err != nil {
			panic(err)
		}
	}
	return ok
}

func (s *jsonPhaseState) set(kind, key string, v any) {
	data, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	s.values[kind+"\x00"+key] = data
}

func (s *jsonPhaseState) RepeatFirst(key string) (string, bool) {
	var method string
	ok := s.get("first", key, &method)
	return method, ok
}
func (s *jsonPhaseState) SetRepeatFirst(key, method string) { s.set("first", key, method) }
func (s *jsonPhaseState) Calls(id string) (CallCounts, bool) {
	var c CallCounts
	ok := s.get("calls", id, &c)
	return c, ok
}
func (s *jsonPhaseState) SetCalls(id string, c CallCounts) { s.set("calls", id, c) }
func (s *jsonPhaseState) Deliveries(key string) (Deliveries, bool) {
	var d Deliveries
	ok := s.get("deliveries", key, &d)
	return d, ok
}
func (s *jsonPhaseState) SetDeliveries(key string, d Deliveries) { s.set("deliveries", key, d) }

// A reader that places a log in runs -- stopping anywhere, keeping its state as JSON, and resuming
// with a new projector -- places every report where one pass over the whole log does.
func TestPhaseProjectorResumesAnywhere(t *testing.T) {
	var log []Event
	// Claude Code's Bash call from the hook, the export and the transcript, the export first.
	bash := claudeBashReports()
	log = append(log, bash[1], bash[2], bash[0], bash[3])
	// Devin reuses read_12: two calls, each reported by the hook and the store.
	read := func(method, action, id, ts string) Event {
		e := withActionCall(actionEvent("devin-cli", method, action, "s2"), "read_12")
		e.Event.ID, e.Timestamp = id, ts
		return e
	}
	log = append(log,
		read(CollectionMethodHook, "tool.invoked", "h1", "2026-12-04T11:00:01Z"), read(CollectionMethodPoll, "tool.invoked", "p1", "2026-12-04T11:00:01Z"),
		read(CollectionMethodHook, "file.read", "h2", "2026-12-04T11:00:02Z"), read(CollectionMethodHook, "tool.invoked", "h3", "2026-12-04T11:00:03Z"),
		read(CollectionMethodPoll, "file.read", "p2", "2026-12-04T11:00:02Z"), read(CollectionMethodPoll, "tool.invoked", "p3", "2026-12-04T11:00:03Z"),
		read(CollectionMethodHook, "file.read", "h4", "2026-12-04T11:00:04Z"), read(CollectionMethodPoll, "file.read", "p4", "2026-12-04T11:00:04Z"),
	)
	// An Oh My Pi edit of three files whose invocation is before the log, then the id's next call.
	edit := func(action, path, id string) Event {
		e := withActionCall(actionEvent("omp", CollectionMethodPlugin, action, "s3"), "edit_1")
		e.Event.ID = id
		if path != "" {
			e.File = &FileInfo{Path: path}
		}
		return e
	}
	log = append(log, edit("file.modified", "a.go", "e1"), edit("file.modified", "b.go", "e2"), edit("tool.invoked", "", "e3"), edit("file.modified", "a.go", "e4"))
	// A report that names no action, delivered twice, and another report under its event.id.
	note := actionEvent("claude_code", CollectionMethodHook, "agent.message", "s1")
	note.Event.ID, note.Timestamp = "note-1", "2026-12-04T10:00:09Z"
	later := note
	later.Timestamp = "2026-12-04T10:00:10Z"
	log = append(log, note, note, later)

	place := func(projector *PhaseProjector, events []Event) []PhasePlace {
		var out []PhasePlace
		for _, e := range events {
			out = append(out, projector.Place(e))
		}
		return out
	}
	whole := place(NewPhaseProjector(newMemoryPhaseState()), log)
	for split := 0; split <= len(log); split++ {
		state := &jsonPhaseState{values: map[string][]byte{}}
		got := append(place(NewPhaseProjector(state), log[:split]), place(NewPhaseProjector(state), log[split:])...)
		for i := range whole {
			if got[i] != whole[i] {
				t.Fatalf("resumed at %d: report %d placed %+v, want %+v", split, i, got[i], whole[i])
			}
		}
	}
	// The log holds each case: a repeat, a later call of a reused id, a later report under an
	// unnamed event.id.
	var repeat, laterCall bool
	for _, p := range whole {
		repeat = repeat || p.Repeat
		laterCall = laterCall || p.Call > 1
	}
	unnamed := whole[len(whole)-3:]
	if !repeat || !laterCall || unnamed[0].ActionID != unnamed[1].ActionID || unnamed[2].ActionID == unnamed[0].ActionID {
		t.Fatalf("the log lacks a case: repeat %t, later call %t, unnamed %+v", repeat, laterCall, unnamed)
	}
}
