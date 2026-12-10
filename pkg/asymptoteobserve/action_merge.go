package asymptoteobserve

import (
	"encoding/json"
	"sort"
	"strings"
	"time"
)

// MergeReports is one action seen whole: every report of it combined into one event. Each capture
// path holds part of what happened -- Claude Code's hook has a command's output and exit code, its
// OTLP export the duration and usage, its transcript the reply -- so no single report is the
// action, and picking one, as first-written-wins dedupe does, always loses the others' part.
//
// The result depends only on the set of reports, never on the order they arrived in or on how
// often one was delivered: reports are put in one canonical order before anything is combined,
// and every rule below is a choice that order makes. So a late report, a retried delivery or a
// replay leaves the action as it was, or adds only what it carried.
//
// Rules, field by field:
//   - Absent or empty fields are filled from the next report that has them, in canonical order:
//     a report of the action before a replay of it, observed before inferred, then hook, plugin,
//     OTLP, gateway, poll, then time and event id. Arrays are taken whole from one report;
//     objects are combined key by key.
//   - content is taken whole from the first report that retained its text, since its hash, byte
//     count and excerpts describe that report's text and no other.
//   - timestamp is the earliest; severity the highest; fidelity observed when any report observed
//     the action.
//   - event.action and event.category come from the most specific observed report, or, when no
//     report observed the action, the most specific of all: a tool call's result (command.executed,
//     file.*, mcp.tool_invoked) over its failure over its completion over its invocation; an
//     approval's denial over its grant over its request. An inferred report -- a grant a hook
//     assumed because it let the call run -- never overrides what was observed.
//   - field_truncated holds only when every report was cut.
//
// The merged event's event.id is id, the action's; sequence is dropped, since it orders one
// writer's stream and the merged event belongs to none.
func MergeReports(id string, reports []Event) Event {
	if len(reports) == 0 {
		return Event{}
	}
	ordered := canonicalReports(reports)
	if len(ordered) == 1 {
		// One report is the action as it is: combining it with nothing changes no field.
		out := ordered[0]
		out.Event.ID = id
		out.Sequence = 0
		return out
	}
	merged := map[string]interface{}{}
	var content interface{}
	truncatedAll := true
	replayAll := true
	for _, report := range ordered {
		m := eventMap(report)
		if c, ok := m["content"]; ok && (content == nil || (!contentIncluded(content) && contentIncluded(c))) {
			content = c
		}
		delete(m, "content")
		fillEmpty(merged, m)
		truncatedAll = truncatedAll && report.Truncated
		replayAll = replayAll && replayRank(report) == 1
	}
	if content != nil {
		merged["content"] = content
	}
	var out Event
	data, err := json.Marshal(merged)
	if err == nil {
		err = json.Unmarshal(data, &out)
	}
	if err != nil {
		return ordered[0]
	}
	out.Event.ID = id
	out.Sequence = 0
	out.Truncated = truncatedAll
	// Objects merge key by key, so a replay's replay_of would mark the original as a copy.
	if out.Action != nil && !replayAll {
		out.Action.ReplayOf = ""
	}
	out.Timestamp = earliestTimestamp(ordered)
	out.Severity = highestSeverity(ordered)
	if anyObserved(ordered) {
		out.Event.Fidelity = FidelityObserved
	}
	if specific := mostSpecificReport(ordered); specific != nil {
		out.Event.Action = specific.Event.Action
		out.Event.Category = specific.Event.Category
	}
	return out
}

// canonicalReports is reports, each distinct report once, in the one order every merge reads
// them in.
func canonicalReports(reports []Event) []Event {
	seen := map[string]bool{}
	out := make([]Event, 0, len(reports))
	for _, report := range reports {
		key := reportIdentity(report)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, report)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if ra, rb := replayRank(a), replayRank(b); ra != rb {
			return ra < rb
		}
		if ra, rb := fidelityRank(a.Event.Fidelity), fidelityRank(b.Event.Fidelity); ra != rb {
			return ra < rb
		}
		if ra, rb := methodRank(a.Harness.CollectionMethod), methodRank(b.Harness.CollectionMethod); ra != rb {
			return ra < rb
		}
		if ta, tb := reportTime(a), reportTime(b); !ta.Equal(tb) {
			return ta.Before(tb)
		}
		return reportIdentity(a) < reportIdentity(b)
	})
	return out
}

func reportKey(e Event) string {
	if e.Event.ID != "" {
		return e.Event.ID
	}
	return EventID(e)
}

// reportIdentity tells one report from another: the same line delivered twice is one report.
// event.id alone does not: a call-keyed event.id is the same on every capture path's report of the
// call, and a fork's copy of a record keeps the original's, so the path, the session and the
// replay mark are part of it.
func reportIdentity(e Event) string {
	session, replay := "", ""
	if e.Session != nil {
		session = e.Session.ID
	}
	if e.Action != nil {
		replay = e.Action.ReplayOf
	}
	return reportKey(e) + "\x00" + e.Harness.CollectionMethod + "\x00" + session + "\x00" + replay
}

// replayRank puts a fork's copy of a record after the record itself, so the merged action keeps
// the session and wording of where it happened.
func replayRank(e Event) int {
	if e.Action != nil && e.Action.ReplayOf != "" {
		return 1
	}
	return 0
}

func fidelityRank(fidelity string) int {
	if fidelity == FidelityObserved {
		return 0
	}
	return 1
}

func methodRank(method string) int {
	switch method {
	case CollectionMethodHook:
		return 0
	case CollectionMethodPlugin:
		return 1
	case CollectionMethodOTLP:
		return 2
	case CollectionMethodGateway:
		return 3
	case CollectionMethodPoll:
		return 4
	}
	return 5
}

func reportTime(e Event) time.Time {
	t, err := ParseTimestamp(e.Timestamp)
	if err != nil {
		return time.Time{}
	}
	return t
}

func eventMap(e Event) map[string]interface{} {
	data, err := json.Marshal(e)
	if err != nil {
		return map[string]interface{}{}
	}
	var m map[string]interface{}
	if json.Unmarshal(data, &m) != nil {
		return map[string]interface{}{}
	}
	return m
}

// fillEmpty copies into dst every field of src that dst lacks or holds empty, combining objects
// key by key.
func fillEmpty(dst, src map[string]interface{}) {
	for key, value := range src {
		current, ok := dst[key]
		if !ok || isEmptyValue(current) {
			if !isEmptyValue(value) {
				dst[key] = value
			} else if !ok {
				dst[key] = value
			}
			continue
		}
		if currentMap, ok := current.(map[string]interface{}); ok {
			if valueMap, ok := value.(map[string]interface{}); ok {
				fillEmpty(currentMap, valueMap)
			}
		}
	}
}

func isEmptyValue(value interface{}) bool {
	switch v := value.(type) {
	case nil:
		return true
	case string:
		return strings.TrimSpace(v) == ""
	case bool:
		return !v
	case float64:
		return v == 0
	case []interface{}:
		return len(v) == 0
	case map[string]interface{}:
		for _, inner := range v {
			if !isEmptyValue(inner) {
				return false
			}
		}
		return true
	}
	return false
}

func contentIncluded(content interface{}) bool {
	m, ok := content.(map[string]interface{})
	if !ok {
		return false
	}
	included, _ := m["included"].(bool)
	return included
}

func earliestTimestamp(reports []Event) string {
	best, bestTime := "", time.Time{}
	for _, report := range reports {
		t, err := ParseTimestamp(report.Timestamp)
		if err != nil || t.IsZero() {
			continue
		}
		if best == "" || t.Before(bestTime) {
			best, bestTime = report.Timestamp, t
		}
	}
	if best == "" {
		return reports[0].Timestamp
	}
	return best
}

var severityOrder = map[Severity]int{SeverityInfo: 1, SeverityLow: 2, SeverityMedium: 3, SeverityHigh: 4, SeverityCritical: 5}

func highestSeverity(reports []Event) Severity {
	best := reports[0].Severity
	for _, report := range reports[1:] {
		if severityOrder[report.Severity] > severityOrder[best] {
			best = report.Severity
		}
	}
	return best
}

func anyObserved(reports []Event) bool {
	for _, report := range reports {
		if report.Event.Fidelity == FidelityObserved {
			return true
		}
	}
	return false
}

// actionSpecificity ranks the event actions that report one tool call or one approval: a higher
// rank says more about what happened.
var actionSpecificity = map[string]int{
	"tool.invoked":       1,
	"tool.completed":     2,
	"tool.failed":        3,
	"mcp.tool_invoked":   4,
	"file.read":          4,
	"file.modified":      4,
	"file.created":       4,
	"file.deleted":       4,
	"command.executed":   4,
	"approval.requested": 1,
	"approval.allowed":   2,
	"approval.denied":    3,
}

func mostSpecificReport(reports []Event) *Event {
	if best := mostSpecificOf(reports, true); best != nil {
		return best
	}
	return mostSpecificOf(reports, false)
}

func mostSpecificOf(reports []Event, observedOnly bool) *Event {
	var best *Event
	bestRank := 0
	for i := range reports {
		if observedOnly && reports[i].Event.Fidelity != FidelityObserved {
			continue
		}
		rank := actionSpecificity[strings.ToLower(strings.TrimSpace(reports[i].Event.Action))]
		if rank > bestRank {
			best, bestRank = &reports[i], rank
		}
	}
	return best
}
