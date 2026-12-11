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
func Emit[E any, P RecordPosition](emit func(schema.Event) error, mapped []E, event func(*E) *schema.Event, record func(*E) (P, bool)) Emitted {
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

// RecordPosition is a store record's position in its session, as a collector's cursor reads it: a
// line number, a record's order, a store's own sequence. Positions rise in the order the store
// holds the session's records.
type RecordPosition interface {
	~int | ~int64 | ~uint64
}

// sequenceIndexBits is how many low bits of a sequence number an event's place in its record takes;
// the record's position takes the bits above, up to maxSequencedPosition, which keeps every number
// below 2^53, the largest integer JSON readers that decode numbers as doubles hold exactly.
const (
	sequenceIndexBits    = 16
	maxSequencedPosition = 1<<(53-sequenceIndexBits) - 1
)

// Sequence numbers the events mapped from store records in Event.Sequence, so readers order the
// events of one instant as the session's store holds them. A record maps to several events
// stamped with the record's own time -- a reply and its token usage, a context listing and its
// skill listing -- and records can share an instant, so the number is the record's position with
// the event's place in that record beneath it: an event of an earlier record sorts before every
// event of a later one, never between them, and within a record events keep the order it produced
// them in. The number depends on nothing but the record, so a record read again on a later sweep,
// after a stop at any record, numbers its events as before.
//
// record is the position of the record an event came from, ok false for an event no record
// produced. Left unsequenced, and not counted in their record:
//   - session.started, which a collector maps with a session's first record only until it has
//     written it once, so counting it would number the rest of that record one way the first time
//     and another on a re-read;
//   - an event with no event.id of its own, which the writer names from its whole line: a number
//     added to that line would give it another id than the same event already written;
//   - an event whose record lies past maxSequencedPosition, or past the 2^16th of its record.
//
// An event that already carries a sequence keeps it.
func Sequence[E any, P RecordPosition](mapped []E, event func(*E) *schema.Event, record func(*E) (P, bool)) {
	var (
		last P
		n    uint64
	)
	for i := range mapped {
		ev := event(&mapped[i])
		pos, ok := record(&mapped[i])
		if !ok || pos < 0 || uint64(pos) > maxSequencedPosition || ev.Event.ID == "" || ev.Event.Action == "session.started" {
			continue
		}
		if n == 0 || pos != last {
			last, n = pos, 0
		}
		n++
		if ev.Sequence == 0 && n < 1<<sequenceIndexBits {
			ev.Sequence = uint64(pos)<<sequenceIndexBits | n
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
