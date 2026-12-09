package sessionsync

import (
	"cmp"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
)

// Cursor is the cursor filed under key in cursors, created empty the first time a session is
// seen. cursors is the map field of a collector's cursor file, created when the file had none.
func Cursor[K comparable, C any](cursors *map[K]*C, key K) *C {
	if *cursors == nil {
		*cursors = map[K]*C{}
	}
	c := (*cursors)[key]
	if c == nil {
		c = new(C)
		(*cursors)[key] = c
	}
	return c
}

// Emitted is how far one session's emit loop got.
type Emitted struct {
	// Written is how many of the mapped events went out, in order, before Err stopped the loop.
	Written int
	// Started is set when one of them was session.started, so the cursor stops reporting it.
	Started bool
	// Err is the sink's error, nil when every event was written.
	Err error
}

// Emit writes the events of mapped in order through emit, stopping at the first that fails. One
// source record maps to several events (a reply's reasoning, text and token usage), so a stop can
// leave a record half written; Through says how far the cursor may move then. record is the
// position of the record an event was mapped from, the one the collector's Through reads; the
// events are numbered by Sequence first.
func Emit[E any, P comparable](emit func(schema.Event) error, mapped []E, event func(*E) *schema.Event, record func(*E) (P, bool)) Emitted {
	Sequence(mapped, event, record)
	var out Emitted
	for i := range mapped {
		ev := event(&mapped[i])
		if err := emit(*ev); err != nil {
			out.Err = err
			return out
		}
		out.Written++
		if ev.Event.Action == "session.started" {
			out.Started = true
		}
	}
	return out
}

// Sequence numbers the events mapped from one store record 1, 2, 3 in the order the record produced
// them, in Event.Sequence. A record maps to several events stamped with the record's own time -- a
// reply and its token usage, a context listing and its skill listing -- and without a number
// readers could order those only by where they landed in the log.
//
// record is the position of the record an event came from, ok false for an event no record
// produced (a session.started), which is left unsequenced. A record's events are mapped together,
// and a cursor resumes only at a whole record (Through), so a record read again on a later sweep
// numbers its events as before. It cannot move an event.id: every collector names its events from
// their source coordinate, which leaves the sequence out. An event that already carries a sequence
// keeps it.
func Sequence[E any, P comparable](mapped []E, event func(*E) *schema.Event, record func(*E) (P, bool)) {
	var (
		last P
		n    uint64
	)
	for i := range mapped {
		pos, ok := record(&mapped[i])
		if !ok {
			continue
		}
		if n == 0 || pos != last {
			last, n = pos, 0
		}
		n++
		if ev := event(&mapped[i]); ev.Sequence == 0 {
			ev.Sequence = n
		}
	}
}

// Through is how far a cursor over source positions (a line number, a record's order, a log
// sequence) may move once the first written events of mapped went out: to the greatest position of
// a written event below every position an unwritten event still holds. A record whose events were
// written only in part stays ahead of the cursor, and the next sweep maps it again whole, under
// the same event ids, rather than dropping what was left of it for good. Every collector that
// moves a position cursor past what it wrote follows this one rule.
//
// pos gives an event's position, or ok false for one that holds none (a session.started derived
// from no record), which neither moves the cursor nor holds it back. An event that a record before
// its own produced, as a tool result pairs with its call, reports the earlier position as its own
// through hold, which is the least position it keeps unread; nil hold uses pos. The result is false
// when no written event qualifies, and the cursor then stays where it was.
func Through[E any, P cmp.Ordered](mapped []E, written int, pos func(*E) (P, bool), hold func(*E) (P, bool)) (P, bool) {
	if hold == nil {
		hold = pos
	}
	var blocked P
	held := false
	for i := written; i < len(mapped); i++ {
		if p, ok := hold(&mapped[i]); ok && (!held || p < blocked) {
			blocked, held = p, true
		}
	}
	var through P
	found := false
	for i := range written {
		p, ok := pos(&mapped[i])
		if !ok || (held && p >= blocked) {
			continue
		}
		if !found || p > through {
			through, found = p, true
		}
	}
	return through, found
}
