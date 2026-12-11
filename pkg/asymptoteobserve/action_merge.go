package asymptoteobserve

import (
	"bytes"
	"encoding/json"
	"sort"
	"strconv"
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
//     OTLP, gateway, poll, then time and event id. A present 0 or false is a value, not an empty
//     field: a hook's exit_code 0 is what the command returned. Arrays are taken whole from one
//     report; objects are combined key by key.
//   - Retained text (retainedTextFields: a prompt's text, a command's output, a diff, a tool's
//     arguments and result, raw, ...) is taken field by field, each whole from one report: the
//     first in canonical order that has it and was not cut, else the first that has it.
//     field_truncated holds when a report text was taken from was cut. content, whose hash, byte
//     count and excerpts describe one report's text and no other, is taken whole from the report
//     the action's text came from first, and is left out when that report wrote none; only when
//     no report has the action's text does it come from the first report with one. A marker
//     never describes text it was not written for.
//   - timestamp is the earliest; severity the highest; fidelity observed when any report observed
//     the action.
//   - event.action and event.category come from the most specific observed report, or, when no
//     report observed the action, the most specific of all: a tool call's result (command.executed,
//     file.*, mcp.tool_invoked) over its failure over its completion over its invocation; an
//     approval's denial over its grant over its request. An inferred report -- a grant a hook
//     assumed because it let the call run -- never overrides what was observed. A model request
//     is token.usage when any report says so, whichever path reported it first. Whether a call
//     failed is its Outcome, not its event.action.
//   - trace is the session's (TraceProjectionID "session:...") when any report places the action
//     in its session, so an action does not move between traces as paths report it.
//   - harness is the leading report's, the first in canonical order, like any field the first
//     report fills: its collection_method is the path whose report leads the merge, not the paths
//     that reported the action. Those are the view's Methods (ActionView.Methods,
//     PhaseView.Methods), which every reader that shows where an action was seen reads.
//
// The merged event's event.id is id, the action's; sequence is dropped, since it orders one
// writer's stream and the merged event belongs to none.
func MergeReports(id string, reports []Event) Event {
	event, _ := mergeReports(id, reports)
	return event
}

// ActionReducerVersion is the version of the rules that turn reports into actions and phases:
// how PhaseProjector and ActionGrouper place and name them, and how MergeReports and Outcome combine them. A
// store that keeps what they computed, or a service that computes it again, compares the version
// it computed under with this one and computes again when they differ. Bump it with any change to
// those rules. 2: a call counted by its results alone keeps the further files of its edit. 3: a
// uid on a call or approval of a runtime whose call ids repeat names it, uncounted. 4: a line's
// stamped action stands only where today's contract names it too, or its identifiers were damaged
// on the way to the log (LineAction). 5: a message queued into a running prompt is a prompt of its
// own (PromptInfo.MessageID). 6: a reply is named by its request where every path reports it whole
// (ActionKindReply). 7: a line its writer cut to fit keeps its stamped action, a reply is named only on a line whose writer stamped one, another path's report of a reply repeats it, and a turn's Stop reply joins the reply its text repeats.
const ActionReducerVersion = 7

// mergeReports is MergeReports, and which of reports each field of the merged event came from
// (Provenance.Sources): nil when reports hold one distinct report, which supplied every field.
func mergeReports(id string, reports []Event) (Event, map[string][]int) {
	if len(reports) == 0 {
		return Event{}, nil
	}
	order := canonicalOrder(reports)
	ordered := make([]Event, len(order))
	for c, i := range order {
		ordered[c] = reports[i]
	}
	if len(ordered) == 1 {
		// One report is the action as it is: combining it with nothing changes no field.
		out := ordered[0]
		out.Event.ID = id
		out.Sequence = 0
		return out, nil
	}
	maps := make([]map[string]interface{}, len(ordered))
	for c, report := range ordered {
		maps[c] = eventMap(report)
		// Set below from all the reports, not filled from one.
		delete(maps[c], "sequence")
		delete(maps[c], "field_truncated")
	}
	merged, truncated, text := mergeRetainedText(ordered, maps)
	sources := map[string][]int{}
	for field, c := range text {
		sources[field] = []int{order[c]}
	}
	replayAll := true
	for c, report := range ordered {
		for _, key := range fillEmpty(merged, maps[c]) {
			sources[key] = append(sources[key], order[c])
		}
		replayAll = replayAll && replayRank(report) == 1
	}
	var out Event
	data, err := json.Marshal(merged)
	if err == nil {
		err = json.Unmarshal(data, &out)
	}
	if err != nil {
		return ordered[0], nil
	}
	out.Event.ID = id
	out.Sequence = 0
	out.Truncated = truncated
	// Objects merge key by key, so a replay's replay_of would mark the original as a copy.
	if out.Action != nil && !replayAll {
		out.Action.ReplayOf = ""
	}
	out.Timestamp = ordered[0].Timestamp
	if c := earliestReport(ordered); c >= 0 {
		out.Timestamp = ordered[c].Timestamp
		sources["timestamp"] = []int{order[c]}
	}
	c := highestSeverityReport(ordered)
	out.Severity = ordered[c].Severity
	sources["severity"] = []int{order[c]}
	if anyObserved(ordered) {
		out.Event.Fidelity = FidelityObserved
	}
	c = mostSpecificReport(ordered)
	if c < 0 {
		c = reportWithAction(ordered, "token.usage")
	}
	if c >= 0 {
		out.Event.Action = ordered[c].Event.Action
		out.Event.Category = ordered[c].Event.Category
		sources["event.action"] = []int{order[c]}
	}
	for c := range ordered {
		if strings.HasPrefix(TraceProjectionID(ordered[c]), "session:") {
			out.Trace = ordered[c].Trace
			sources["trace"] = []int{order[c]}
			break
		}
	}
	return out, sources
}

// Provenance is what a view's reports say of where and when its action happened, and which of
// them each field of its merged event came from.
type Provenance struct {
	// FirstAt and LastAt are the earliest and latest timestamps its reports name, as written.
	FirstAt string
	LastAt  string
	// Sessions are the sessions the action happened in, and ReplaySessions those a fork or a
	// branch copied it into (action.replay_of), each in canonical order.
	Sessions       []string
	ReplaySessions []string
	// Files are the files its reports name, each path once with the first report's block of it:
	// every file of an edit that changed several, where the merged event keeps one.
	Files []FileInfo
	// Sources names, for each field of the merged event, the reports it was taken from, as
	// indices into the view's Reports: a retained text field ("prompt.text", "command.output",
	// ...) and "content" from one; an object ("command", "harness", ...) from each report that
	// added to it; "timestamp", "severity", "event.action" and "trace" from the report that
	// decided them. It is nil when the view has one distinct report, which supplied every field.
	Sources map[string][]int
}

// newProvenance is the provenance of a view of reports whose merge took its fields from sources.
func newProvenance(reports []Event, sources map[string][]int) Provenance {
	p := Provenance{Sources: sources}
	var first, last time.Time
	for _, report := range reports {
		t := reportTime(report)
		if t.IsZero() {
			continue
		}
		if p.FirstAt == "" || t.Before(first) {
			p.FirstAt, first = report.Timestamp, t
		}
		if p.LastAt == "" || t.After(last) {
			p.LastAt, last = report.Timestamp, t
		}
	}
	seenSession, seenPath := map[string]bool{}, map[string]bool{}
	for _, i := range canonicalOrder(reports) {
		report := reports[i]
		if report.Session != nil && report.Session.ID != "" {
			key := strconv.Itoa(replayRank(report)) + report.Session.ID
			if !seenSession[key] {
				seenSession[key] = true
				if replayRank(report) == 1 {
					p.ReplaySessions = append(p.ReplaySessions, report.Session.ID)
				} else {
					p.Sessions = append(p.Sessions, report.Session.ID)
				}
			}
		}
		if report.File != nil && report.File.Path != "" && !seenPath[report.File.Path] {
			seenPath[report.File.Path] = true
			p.Files = append(p.Files, *report.File)
		}
	}
	return p
}

// retainedTextFields are the fields that hold retained text, each by its JSON path: the fields
// StripToMetadata removes (a test holds the two to one list). The first four are the writer's own
// words, the input it read and the meeting a question was asked in, rather than what the action
// said or did, so they never choose the content marker (actionText).
var retainedTextFields = [][]string{
	{"message"},
	{"raw"},
	{"meeting", "title"},
	{"meeting", "participants"},
	{"prompt", "text"},
	{"command", "output"},
	{"file", "diff"},
	{"approval", "reason"},
	{"policy", "reason"},
	{"gen_ai", "input"},
	{"gen_ai", "output"},
	{"gen_ai", "system_instructions"},
	{"gen_ai", "retrieval"},
	{"gen_ai", "tool", "description"},
	{"gen_ai", "tool", "definitions"},
	{"gen_ai", "tool", "call", "arguments"},
	{"gen_ai", "tool", "call", "result"},
	{"gen_ai", "evaluation", "explanation"},
	{"gen_ai", "agent", "description"},
	{"gen_ai", "request", "stop_sequences"},
}

// actionText reports a retained text field that holds what the action said or did: any but the
// writer's message, the raw input, and the meeting's title and participants.
func actionText(field []string) bool {
	return len(field) > 1 && field[0] != "meeting"
}

// mergeRetainedText takes the retained text and content of ordered (canonical order, maps their
// events as maps) by MergeReports' rules: the merged event so far, whether a report text was taken
// from was cut, and which report (its index in ordered) each field it set came from. It removes
// every retained text field and content from maps, so the fill that follows cannot add another
// report's text.
func mergeRetainedText(ordered []Event, maps []map[string]interface{}) (map[string]interface{}, bool, map[string]int) {
	// Whole before cut, each in canonical order.
	byText := make([]int, len(ordered))
	for i := range byText {
		byText[i] = i
	}
	sort.SliceStable(byText, func(a, b int) bool {
		return !ordered[byText[a]].Truncated && ordered[byText[b]].Truncated
	})
	merged := map[string]interface{}{}
	from := map[string]int{}
	truncated := false
	source := -1
	for _, field := range retainedTextFields {
		for _, i := range byText {
			value, ok := fieldAt(maps[i], field)
			if !ok || isEmptyValue(value) {
				continue
			}
			setFieldAt(merged, field, value)
			from[strings.Join(field, ".")] = i
			truncated = truncated || ordered[i].Truncated
			if actionText(field) && (source < 0 || textRank(byText, i) < textRank(byText, source)) {
				source = i
			}
			break
		}
	}
	if source >= 0 {
		if content, ok := maps[source]["content"]; ok {
			merged["content"] = content
			from["content"] = source
		}
	} else {
		for i := range maps {
			if content, ok := maps[i]["content"]; ok {
				merged["content"] = content
				from["content"] = i
				break
			}
		}
	}
	for i := range maps {
		for _, field := range retainedTextFields {
			deleteFieldAt(maps[i], field)
		}
		delete(maps[i], "content")
	}
	return merged, truncated, from
}

// textRank is where report i stands in byText.
func textRank(byText []int, i int) int {
	for rank, j := range byText {
		if j == i {
			return rank
		}
	}
	return len(byText)
}

func fieldAt(m map[string]interface{}, path []string) (interface{}, bool) {
	for _, key := range path[:len(path)-1] {
		inner, ok := m[key].(map[string]interface{})
		if !ok {
			return nil, false
		}
		m = inner
	}
	value, ok := m[path[len(path)-1]]
	return value, ok
}

func setFieldAt(m map[string]interface{}, path []string, value interface{}) {
	for _, key := range path[:len(path)-1] {
		inner, ok := m[key].(map[string]interface{})
		if !ok {
			inner = map[string]interface{}{}
			m[key] = inner
		}
		m = inner
	}
	m[path[len(path)-1]] = value
}

// deleteFieldAt removes path from m, and every object the removal leaves empty, as a writer leaves
// out an empty block.
func deleteFieldAt(m map[string]interface{}, path []string) {
	if len(path) == 1 {
		delete(m, path[0])
		return
	}
	inner, ok := m[path[0]].(map[string]interface{})
	if !ok {
		return
	}
	deleteFieldAt(inner, path[1:])
	if len(inner) == 0 {
		delete(m, path[0])
	}
}

// reportWithAction is the first of reports whose event.action is action, -1 when none is.
func reportWithAction(reports []Event, action string) int {
	for i := range reports {
		if strings.EqualFold(strings.TrimSpace(reports[i].Event.Action), action) {
			return i
		}
	}
	return -1
}

// The outcomes of a tool call (Outcome).
const (
	OutcomeSucceeded = "succeeded"
	OutcomeFailed    = "failed"
)

// Outcome is how a tool call ended, as its reports tell it: failed when any report says so -- a
// tool.failed, an error, a nonzero exit code -- whatever another path reported of the same call,
// since a report of a result (file.modified) says what was attempted, not whether it worked;
// succeeded when a report shows the call finished and none says it failed; empty while no report
// shows it finished, and for any other kind of action. An action that names either phase of a call
// (mcp.tool_invoked, which a transcript writes for the call before it runs) shows it finished only
// by carrying what a finished call has.
//
// Reports that name no action (kind "") are still a tool call's when one of them says so (an
// unkeyed tool call: no trusted call id, no session, a legacy line), so every reader that asks how
// a tool call ended gets one answer whether or not its runtime names the call.
func Outcome(kind string, reports []Event) string {
	if kind != ActionKindToolCall && (kind != "" || !unkeyedToolCall(reports)) {
		return ""
	}
	finished := false
	for _, report := range reports {
		r := toolReportOf(report)
		if r.action == "tool.failed" || r.errorType || (report.Command != nil && report.Command.ExitCode != nil && *report.Command.ExitCode != 0) {
			return OutcomeFailed
		}
		if phase, ok := phaseOf(r.action); (ok && phase.rank >= 2 && !r.dualPhase()) || r.completion() {
			finished = true
		}
	}
	if finished {
		return OutcomeSucceeded
	}
	return ""
}

// unkeyedToolCall reports reports that name no action but describe a tool call: one reports a phase
// of a tool call, or reports no phase and carries a command or tool.
func unkeyedToolCall(reports []Event) bool {
	for _, report := range reports {
		phase, ok := phaseOf(report.Event.Action)
		if ok && phase.kind == ActionKindToolCall || !ok && (report.Command != nil || report.Tool != nil) {
			return true
		}
	}
	return false
}

// canonicalOrder is the one order every merge reads reports in, as indices into reports, each
// distinct report once. Of two reports with one identity whose bodies differ -- a re-swept record
// after a mapper change -- the one whose JSON sorts first is kept, whichever was given first.
func canonicalOrder(reports []Event) []int {
	at := map[string]int{}
	out := make([]int, 0, len(reports))
	for i, report := range reports {
		key := ReportIdentity(report)
		k, seen := at[key]
		if !seen {
			at[key] = len(out)
			out = append(out, i)
			continue
		}
		kept, _ := json.Marshal(reports[out[k]])
		this, _ := json.Marshal(report)
		if bytes.Compare(this, kept) < 0 {
			out[k] = i
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := reports[out[i]], reports[out[j]]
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
		return ReportIdentity(a) < ReportIdentity(b)
	})
	return out
}

func reportKey(e Event) string {
	if e.Event.ID != "" {
		return e.Event.ID
	}
	return EventID(e)
}

// ReportIdentity tells one report from another: the same line delivered twice is one report.
// event.id alone does not: a call-keyed event.id is the same on every capture path's report of the
// call, and a fork's copy of a record keeps the original's, so the path, the session and the
// replay mark are part of it.
func ReportIdentity(e Event) string {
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

// reportTime is the instant a report names, zero when it names none.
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
// key by key, and returns the keys of dst it added to.
func fillEmpty(dst, src map[string]interface{}) []string {
	var added []string
	for key, value := range src {
		if fillField(dst, key, value) {
			added = append(added, key)
		}
	}
	return added
}

// fillField is fillEmpty for one field of src, and whether it added anything to dst.
func fillField(dst map[string]interface{}, key string, value interface{}) bool {
	current, ok := dst[key]
	if !ok || isEmptyValue(current) {
		if !isEmptyValue(value) {
			dst[key] = value
			return true
		}
		if !ok {
			dst[key] = value
		}
		return false
	}
	currentMap, isMap := current.(map[string]interface{})
	valueMap, valueIsMap := value.(map[string]interface{})
	if !isMap || !valueIsMap {
		return false
	}
	added := false
	for k, v := range valueMap {
		if fillField(currentMap, k, v) {
			added = true
		}
	}
	return added
}

// isEmptyValue reports a field no report filled: absent, blank, or an object or array of nothing.
// 0 and false are values: a writer leaves out a zero it has no value for (omitempty), so one it
// wrote -- exit_code 0, required false -- is what it saw.
func isEmptyValue(value interface{}) bool {
	switch v := value.(type) {
	case nil:
		return true
	case string:
		return strings.TrimSpace(v) == ""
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

// earliestReport is the report that names the earliest instant, -1 when none names one.
func earliestReport(reports []Event) int {
	best, bestTime := -1, time.Time{}
	for i, report := range reports {
		t := reportTime(report)
		if t.IsZero() {
			continue
		}
		if best < 0 || t.Before(bestTime) {
			best, bestTime = i, t
		}
	}
	return best
}

// highestSeverityReport is the first report of the highest severity.
func highestSeverityReport(reports []Event) int {
	best := 0
	for i, report := range reports[1:] {
		if report.Severity.Rank() > reports[best].Severity.Rank() {
			best = i + 1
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

// specificity is how much a report says about what happened, by the phase it reports
// (actionPhases): 0 for an action no phase names.
func specificity(e Event) int {
	phase, _ := phaseOf(e.Event.Action)
	return phase.rank
}

// mostSpecificReport is the most specific observed report, else the most specific of all, -1 when
// no report names a phase.
func mostSpecificReport(reports []Event) int {
	if best := mostSpecificOf(reports, true); best >= 0 {
		return best
	}
	return mostSpecificOf(reports, false)
}

func mostSpecificOf(reports []Event, observedOnly bool) int {
	best, bestRank := -1, 0
	for i := range reports {
		if observedOnly && reports[i].Event.Fidelity != FidelityObserved {
			continue
		}
		if rank := specificity(reports[i]); rank > bestRank {
			best, bestRank = i, rank
		}
	}
	return best
}
