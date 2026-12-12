package asymptoteobserve

import (
	"math"
	"time"
)

// OrderKey is where an event sits in the order events happened: the one order every reader that
// puts events in time order compares by -- the dashboard's lists and its history, a shared trace,
// the rules engine -- so no two of them place one event differently.
//
//   - Time first (OrderTime), because it is the one field every capture path stamps from the same
//     clock.
//   - Sequence next, for events at one instant: an unsequenced event (written before sequence
//     stamping) comes before a sequenced one, and two sequenced events go by sequence. It orders
//     one writer's stream: a batch of metric datapoints that all carry one export's collection
//     instant, or the events a session sync mapped from one store record.
//   - Position last: where the reader found the event (its place in the log, or in the input), so
//     the order is total and one log always sorts one way.
type OrderKey struct {
	Time     int64
	Sequence uint64
	Position int64
}

// NewOrderKey is the key of an event stamped timestamp with sequence, found at position.
func NewOrderKey(timestamp string, sequence uint64, position int64) OrderKey {
	at, _ := ParseTimestamp(timestamp)
	return OrderKey{Time: OrderTime(at), Sequence: sequence, Position: position}
}

// Compare is -1 when k comes before o, 1 when after, and 0 for the same key.
func (k OrderKey) Compare(o OrderKey) int {
	switch {
	case k.Time != o.Time:
		return compareInt(k.Time, o.Time)
	case (k.Sequence != 0) != (o.Sequence != 0):
		if k.Sequence == 0 {
			return -1
		}
		return 1
	case k.Sequence != o.Sequence:
		if k.Sequence < o.Sequence {
			return -1
		}
		return 1
	}
	return compareInt(k.Position, o.Position)
}

// OrderTime is at as OrderKey.Time: Unix nanoseconds, clamped for a year outside what they can
// hold. The zero time -- a timestamp that is missing or does not parse -- is math.MaxInt64, after
// every real instant: nothing says when such an event happened, so it is not placed ahead of the
// events that can be placed, and among other untimed events it keeps its position.
func OrderTime(at time.Time) int64 {
	switch {
	case at.IsZero():
		return math.MaxInt64
	case at.Year() < 1678:
		return math.MinInt64 + 1
	case at.Year() > 2261:
		return math.MaxInt64 - 1
	}
	return at.UnixNano()
}

func compareInt(a, b int64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}
