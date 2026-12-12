package threatrules

import (
	"sort"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// SortEvents puts a raw event stream into the order the events actually happened, in
// place, so correlation stops inheriting the order the lines happened to land in the log.
//
// Append order is not emission order. The hook adapter writes synchronously the moment a
// tool call is intercepted, while the collector exporter writes on its export interval,
// so a hook event for 10:00:01 routinely lands in the file after a collector event for
// 10:00:06. The rules engine evaluates an ordered sequence by contract (see
// spec/threat-rules/SPEC.md), which makes putting the stream in order the caller's job:
// every ordered-window rule silently misses when it is handed append order instead.
//
// The order is asymptoteobserve.OrderKey's, the one every reader of the log sorts by, with the
// event's input position as its position: timestamp, then sequence (an unsequenced event before a
// sequenced one at the same instant), then input position. An event whose timestamp is absent or
// unparseable comes after every timed one.
func SortEvents(events []asymptoteobserve.Event) {
	order := SortOrder(events)
	if order == nil {
		return
	}
	sorted := make([]asymptoteobserve.Event, len(events))
	for i, k := range order {
		sorted[i] = events[k]
	}
	copy(events, sorted)
}

// SortOrder is the order SortEvents puts events in, as their positions: the event SortEvents puts
// i-th is events[SortOrder(events)[i]]. It is nil for fewer than two events, which are in order.
// A caller that keeps something beside each event uses it to keep that beside the sorted events.
func SortOrder(events []asymptoteobserve.Event) []int {
	if len(events) < 2 {
		return nil
	}
	keys := make([]asymptoteobserve.OrderKey, len(events))
	for i := range events {
		keys[i] = asymptoteobserve.NewOrderKey(events[i].Timestamp, events[i].Sequence, int64(i))
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].Compare(keys[j]) < 0 })
	order := make([]int, len(keys))
	for i := range keys {
		order[i] = int(keys[i].Position)
	}
	return order
}
