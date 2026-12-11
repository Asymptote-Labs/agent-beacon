package sessionsync

import "testing"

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
