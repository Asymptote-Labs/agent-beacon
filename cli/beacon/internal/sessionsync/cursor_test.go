package sessionsync

import (
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
)

type positioned struct{ pos, retryFrom int }

func position(p *positioned) (int, bool) { return p.pos, p.pos > 0 }

// One record can map to several events (a prompt and its session.handoff link), so the cursor
// passes a record only once all of its events are written.
func TestThroughNeverSkipsARecordsRemainingEvents(t *testing.T) {
	mapped := []positioned{{pos: 1}, {pos: 2}, {pos: 2}, {pos: 3}, {pos: 3}}
	for _, tc := range []struct {
		written, want int
		ok            bool
	}{
		{written: 0},                    // nothing written
		{written: 1, want: 1, ok: true}, // record 1 done, record 2 retried
		{written: 2, want: 1, ok: true}, // half of record 2 written: retry record 2
		{written: 3, want: 2, ok: true},
		{written: 4, want: 2, ok: true}, // half of record 3 written: retry record 3
		{written: 5, want: 3, ok: true},
	} {
		if got, ok := Through(mapped, tc.written, position, nil); got != tc.want || ok != tc.ok {
			t.Errorf("written %d: Through = %d, %v; want %d, %v", tc.written, got, ok, tc.want, tc.ok)
		}
	}
}

// An event without a position (session.started) neither moves nor holds the cursor, and an event
// that accounts for earlier records holds the cursor before the first of them.
func TestThroughHonoursHolds(t *testing.T) {
	mapped := []positioned{{pos: 0}, {pos: 2}, {pos: 4}, {pos: 6, retryFrom: 3}}
	hold := func(p *positioned) (int, bool) {
		if p.retryFrom > 0 {
			return p.retryFrom, true
		}
		return position(p)
	}
	if got, ok := Through(mapped[:1], 0, position, nil); ok {
		t.Fatalf("an unwritten session.started held the cursor at %d", got)
	}
	if got, ok := Through(mapped, 3, position, hold); !ok || got != 2 {
		t.Fatalf("Through = %d, %v; want 2: the usage event on line 6 accounts for line 3 on", got, ok)
	}
}

// A store record maps to several events stamped with the record's time, and records can share an
// instant. The sync numbers each event by its record's position and its place in the record, so
// at one instant every event of an earlier record comes before every event of a later one, never
// between them; and since the number depends on the record alone, a sweep that resumes at any
// record, or re-reads one without the session.started it wrote before, numbers it as before.
func TestSequenceKeepsTheStoreOrderOfRecordsThatShareAnInstant(t *testing.T) {
	type mapped struct {
		line  int
		event schema.Event
	}
	ev := func(action string) schema.Event {
		return schema.Event{Event: schema.EventInfo{ID: action, Action: action}}
	}
	kept := ev("kept")
	kept.Sequence = 9
	full := []mapped{
		{line: 1, event: ev("session.started")}, {line: 1, event: ev("prompt")}, {line: 1, event: ev("reply")},
		{line: 2, event: ev("reasoning")}, {line: 2, event: kept}, {line: 2, event: schema.Event{Event: schema.EventInfo{Action: "named.by.its.line"}}}, {line: 2, event: ev("usage")},
		{line: 3, event: ev("result")},
	}
	eventOf := func(m *mapped) *schema.Event { return &m.event }
	recordOf := func(m *mapped) (int, bool) { return m.line, true }

	// A re-read of record 1 without its session.started, and a sweep resumed at record 2.
	reread := append([]mapped(nil), full[1:]...)
	resumed := append([]mapped(nil), full[3:]...)
	Sequence(full, eventOf, recordOf)
	want := []uint64{0, 1<<16 | 1, 1<<16 | 2, 2<<16 | 1, 9, 0, 2<<16 | 3, 3<<16 | 1}
	for i, m := range full {
		if m.event.Sequence != want[i] {
			t.Errorf("event %d (%s, line %d): sequence %d, want %d", i, m.event.Event.Action, m.line, m.event.Sequence, want[i])
		}
	}
	// Ordered by sequence, record 1's events all come before record 2's, which come before
	// record 3's: no event of a later record sorts between two of an earlier one.
	if !(full[2].event.Sequence < full[3].event.Sequence && full[6].event.Sequence < full[7].event.Sequence) {
		t.Fatalf("records interleave: %v", want)
	}
	for _, again := range [][]mapped{reread, resumed} {
		Sequence(again, eventOf, recordOf)
		offset := len(full) - len(again)
		for i, m := range again {
			if m.event.Sequence != full[offset+i].event.Sequence {
				t.Errorf("%s read again: sequence %d, the full sweep gave %d", m.event.Event.Action, m.event.Sequence, full[offset+i].event.Sequence)
			}
		}
	}
}
