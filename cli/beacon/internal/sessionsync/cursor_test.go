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

// A store record maps to several events stamped with the record's time, so the sync numbers them
// by record; and since a cursor resumes at a whole record, a sweep that resumes after an earlier
// record numbers the rest as a full sweep did, even when that earlier record shares their instant.
func TestSequenceNumbersTheEventsOfOneRecord(t *testing.T) {
	type mapped struct {
		line  int
		event schema.Event
	}
	kept := schema.Event{Sequence: 9}
	full := []mapped{{line: 0}, {line: 1}, {line: 1}, {line: 2}, {line: 2, event: kept}, {line: 2}, {line: 3}}
	eventOf := func(m *mapped) *schema.Event { return &m.event }
	recordOf := func(m *mapped) (int, bool) { return m.line, m.line > 0 }

	resumed := append([]mapped(nil), full[3:]...)
	Sequence(full, eventOf, recordOf)
	want := []uint64{0, 1, 2, 1, 9, 3, 1}
	for i, m := range full {
		if m.event.Sequence != want[i] {
			t.Errorf("event %d (line %d): sequence %d, want %d", i, m.line, m.event.Sequence, want[i])
		}
	}
	Sequence(resumed, eventOf, recordOf)
	for i, m := range resumed {
		if m.event.Sequence != full[3+i].event.Sequence {
			t.Errorf("resumed event %d: sequence %d, the full sweep gave %d", i, m.event.Sequence, full[3+i].event.Sequence)
		}
	}
}
