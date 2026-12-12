package asymptoteobserve

import (
	"encoding/json"
	"math"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// TimestampFormat is the canonical layout for a Beacon event timestamp: RFC3339 in UTC
// with fixed-width nanoseconds.
//
// It is deliberately not time.RFC3339Nano. That layout trims trailing zeros from the
// fractional second, so the same clock renders at three different widths depending on the
// value it happens to land on ("...:05Z", "...:05.5Z", "...:05.000000001Z"). Fixed width
// keeps every event the same shape, which is what makes a byte-wise comparison of two
// UTC event timestamps agree with their chronological order -- something SIEM queries,
// `sort` over a JSONL tail, and human eyes on a log all end up relying on.
const TimestampFormat = "2006-01-02T15:04:05.000000000Z07:00"

// FormatTimestamp renders t as a canonical Beacon event timestamp. Every writer of the
// endpoint event stream goes through here, so the two capture paths -- the hook adapter
// and the collector exporter -- stamp the same instant the same way.
func FormatTimestamp(t time.Time) string {
	return t.UTC().Format(TimestampFormat)
}

// ParseTimestamp parses a Beacon event timestamp. It accepts the canonical nanosecond
// form and the second-resolution RFC3339 that agents wrote before nanosecond stamping,
// so a log spanning an agent upgrade still reads back end to end.
func ParseTimestamp(value string) (time.Time, error) {
	return time.Parse(time.RFC3339Nano, value)
}

// ParseAnyTimestamp reads a timestamp in any shape a runtime's store writes one: a time.Time, an
// RFC 3339 string (ParseTimestamp), or a Unix epoch as a JSON number, a Go number or a numeric
// string. It is the one reading every session collector applies, so one store value dates its
// event alike wherever it is read; ok is false for a value that names no instant.
//
// An epoch's unit is read from its size, the same for a number and a numeric string: below 1e12
// it is seconds (1e12 seconds is the year 33658, and 1e12 milliseconds is 2001), below 1e15
// milliseconds, below 1e18 microseconds, and nanoseconds above. A fractional epoch keeps its
// fraction (1717000000.5 is half a second past). Zero, a negative number and NaN name no instant:
// a store writes them for a time it does not have.
func ParseAnyTimestamp(value interface{}) (time.Time, bool) {
	switch v := value.(type) {
	case time.Time:
		return v.UTC(), !v.IsZero()
	case float64:
		return epochTimestamp(v)
	case float32:
		return epochTimestamp(float64(v))
	case int:
		return epochTimestamp(float64(v))
	case int64:
		return epochTimestamp(float64(v))
	case json.Number:
		n, err := v.Float64()
		if err != nil {
			return time.Time{}, false
		}
		return epochTimestamp(n)
	case string:
		text := strings.TrimSpace(v)
		if n, err := strconv.ParseFloat(text, 64); err == nil {
			return epochTimestamp(n)
		}
		if t, err := ParseTimestamp(text); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

func epochTimestamp(n float64) (time.Time, bool) {
	if math.IsNaN(n) || math.IsInf(n, 0) || n <= 0 {
		return time.Time{}, false
	}
	whole, frac := math.Modf(n)
	switch {
	case n < 1e12:
		return time.Unix(int64(whole), int64(frac*1e9)).UTC(), true
	case n < 1e15:
		return time.UnixMilli(int64(whole)).Add(time.Duration(frac * 1e6)).UTC(), true
	case n < 1e18:
		return time.UnixMicro(int64(whole)).Add(time.Duration(frac * 1e3)).UTC(), true
	case n < math.MaxInt64:
		return time.Unix(0, int64(n)).UTC(), true
	}
	return time.Time{}, false
}

// Sequencer hands out the monotonic emission counter carried in Event.Sequence. It is
// safe for concurrent use, which the hook adapter needs (a single hook invocation can
// emit several events) and the collector exporter needs (the pipeline may call the
// consume functions for logs, traces and metrics at the same time).
type Sequencer struct {
	n atomic.Uint64
}

// Next returns the next sequence number for this writer, starting at 1. Zero is reserved
// to mean "unsequenced" so an absent counter is distinguishable from the first event, and
// is never handed out.
func (s *Sequencer) Next() uint64 {
	return s.n.Add(1)
}
