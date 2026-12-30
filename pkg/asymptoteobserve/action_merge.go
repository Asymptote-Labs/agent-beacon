package asymptoteobserve

import (
	"bytes"
	"encoding/json"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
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
// (ActionKindReply). 7: a line its writer cut to fit keeps its stamped action, a reply is named only on a line whose writer stamped one, another path's report of a reply repeats it, a turn's Stop reply joins the reply its text repeats, model request reports repeat each other, and phase ids count actions within a session. 8: a prompt its runtime names by its text and submit time alone (Codex) repeats another path's report of the same text and time in its session.
// 9: a Cursor or Copilot prompt no shared id names joins another path's report of the same text made close to it, and VS Code's Agent Host names its calls by the Copilot runtime's ids.
const ActionReducerVersion = 9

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
	var out Event
	truncated, sources := newMerger(ordered).merge(reflect.ValueOf(&out).Elem(), ordered, order)
	out.Event.ID = id
	out.Truncated = truncated
	replayAll := true
	for _, report := range ordered {
		replayAll = replayAll && replayRank(report) == 1
	}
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
	{"network", "path"},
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

// mergeSkips are the fields the fill (merger.fill) leaves alone, by JSON path: the retained text
// and content, which come whole from one report (merger.takeText), and sequence and
// field_truncated, which mergeReports sets from all the reports. A node with children is an object
// on the way to retained text: a report's object there counts as written only when it holds a
// field besides its text, as a writer leaves out a block it has nothing else for.
var mergeSkips = func() *mergePath {
	root := &mergePath{}
	for _, path := range retainedTextFields {
		root.add(path)
	}
	for _, field := range []string{"content", "sequence", "field_truncated"} {
		root.add([]string{field})
	}
	return root
}()

// mergePath is one field of mergeSkips.
type mergePath struct {
	leaf     bool
	children map[string]*mergePath
}

func (p *mergePath) add(path []string) {
	for _, name := range path {
		next := p.children[name]
		if next == nil {
			if p.children == nil {
				p.children = map[string]*mergePath{}
			}
			next = &mergePath{}
			p.children[name] = next
		}
		p = next
	}
	p.leaf = true
}

// child is the field name under p, nil when p is nil or names no such field.
func (p *mergePath) child(name string) *mergePath {
	if p == nil {
		return nil
	}
	return p.children[name]
}

// textField is a retained text field (retainedTextFields) as an Event holds it: the struct field
// at each step of its JSON path, resolved once.
type textField struct {
	name   string // the JSON path, dotted: its key in Provenance.Sources
	steps  []jsonField
	action bool // actionText
}

var textFields = func() []textField {
	fields := make([]textField, len(retainedTextFields))
	for i, path := range retainedTextFields {
		field := textField{name: strings.Join(path, "."), action: actionText(path)}
		t := reflect.TypeFor[Event]()
		for _, name := range path {
			step := jsonFieldNamed(t, name)
			field.steps = append(field.steps, step)
			if t = t.Field(step.index).Type; t.Kind() == reflect.Pointer {
				t = t.Elem()
			}
		}
		fields[i] = field
	}
	return fields
}()

// eventContentField is Event's content.
var eventContentField = jsonFieldNamed(reflect.TypeFor[Event](), "content")

// in is the field in report, and whether report wrote it: every object on its path is there.
func (f *textField) in(report reflect.Value) (reflect.Value, bool) {
	for _, step := range f.steps[:len(f.steps)-1] {
		if report = objectOf(report.Field(step.index)); !report.IsValid() || report.Kind() != reflect.Struct {
			return reflect.Value{}, false
		}
	}
	leaf := f.steps[len(f.steps)-1]
	value := report.Field(leaf.index)
	return value, !leaf.omitted(value)
}

// dst is the field in out, with every object on its path made.
func (f *textField) dst(out reflect.Value) reflect.Value {
	for _, step := range f.steps[:len(f.steps)-1] {
		if out = out.Field(step.index); out.Kind() == reflect.Pointer {
			if out.IsNil() {
				out.Set(reflect.New(out.Type().Elem()))
			}
			out = out.Elem()
		}
	}
	return out.Field(f.steps[len(f.steps)-1].index)
}

// merger combines reports into one event by MergeReports' rules. The rules are about the event as
// a writer writes it and a reader reads it, its JSON -- which fields a report wrote, which it left
// blank, which are objects -- so the merger reads those facts off each typed report through its
// json tags (jsonTypeOf) and builds the merged event field by field: the event encoding every
// report, combining the objects and decoding the result would make, without the encoding. Every
// projection of a log merges each of its actions, and that round trip cost more than the rest of
// the projection. A field the JSON never holds (`json:"-"`, unexported) is left zero in the merged
// event, as decoding left it; an embedded struct is a field of its own name (Event has none).
//
// No report is changed: an object two reports contribute to is a new one, and a field taken whole
// shares the report's value, as a one-report view shares all of it.
type merger struct {
	reports []reflect.Value // the ordered reports
	all     []int           // 0..len(reports)-1: the root column's reports
	added   []bool          // which reports added to the top-level field being filled
	// values is a stack of the columns being combined, the same field of several reports, and ats
	// the report each came from; one slab for every level, so a column costs no allocation.
	values []reflect.Value
	ats    []int
}

func newMerger(ordered []Event) *merger {
	m := &merger{
		reports: make([]reflect.Value, len(ordered)),
		all:     make([]int, len(ordered)),
		added:   make([]bool, len(ordered)),
		values:  make([]reflect.Value, 0, 8*len(ordered)),
		ats:     make([]int, 0, 8*len(ordered)),
	}
	for c := range ordered {
		m.reports[c] = reflect.ValueOf(&ordered[c]).Elem()
		m.all[c] = c
	}
	return m
}

// merge fills out, a zero Event, from the reports (ordered, the canonical order; order maps a
// position in it to the caller's index): the retained text and content, then every other field.
// It returns whether a report text was taken from was cut, and which reports each field came
// from: a top-level field from every report that added to it.
func (m *merger) merge(out reflect.Value, ordered []Event, order []int) (bool, map[string][]int) {
	sources := map[string][]int{}
	truncated := m.takeText(out, ordered, order, sources)
	for _, f := range jsonTypeOf(out.Type()).fields {
		node := mergeSkips.child(f.name)
		if node != nil && node.leaf {
			continue
		}
		clear(m.added)
		base := len(m.values)
		for _, report := range m.reports {
			m.values = append(m.values, report.Field(f.index))
		}
		m.fill(out.Field(f.index), f, m.values[base:], m.all, node)
		m.values = m.values[:base]
		for c, added := range m.added {
			if added {
				sources[f.name] = append(sources[f.name], order[c])
			}
		}
	}
	return truncated, sources
}

// takeText sets out's retained text and content by MergeReports' rules, each field whole from one
// report, and records in sources which. It returns whether a report text was taken from was cut.
func (m *merger) takeText(out reflect.Value, ordered []Event, order []int, sources map[string][]int) bool {
	// Whole before cut, each in canonical order.
	byText := make([]int, 0, len(ordered))
	for c := range ordered {
		if !ordered[c].Truncated {
			byText = append(byText, c)
		}
	}
	for c := range ordered {
		if ordered[c].Truncated {
			byText = append(byText, c)
		}
	}
	truncated := false
	source, sourceRank := -1, 0
	for i := range textFields {
		field := &textFields[i]
		for rank, c := range byText {
			value, ok := field.in(m.reports[c])
			if !ok || jsonBlank(value) {
				continue
			}
			m.copyInto(field.dst(out), value)
			sources[field.name] = []int{order[c]}
			truncated = truncated || ordered[c].Truncated
			if field.action && (source < 0 || rank < sourceRank) {
				source, sourceRank = c, rank
			}
			break
		}
	}
	content := -1
	if source >= 0 {
		if ordered[source].Content != nil {
			content = source
		}
	} else {
		for c := range ordered {
			if ordered[c].Content != nil {
				content = c
				break
			}
		}
	}
	if content >= 0 {
		m.copyInto(out.Field(eventContentField.index), m.reports[content].Field(eventContentField.index))
		sources["content"] = []int{order[content]}
	}
	return truncated
}

// copyInto sets dst, a zero field, to value as decoding value's JSON would.
func (m *merger) copyInto(dst, value reflect.Value) {
	base := len(m.values)
	m.values = append(m.values, value)
	m.take(dst, m.values[base:], nil, nil)
	m.values = m.values[:base]
}

// fill sets dst to the field f of the reports, col[i] from report at[i] (at is nil for a copy,
// whose reports add nothing), by MergeReports' fill: the first report that filled the field gives
// its value, an object combined key by key with the later reports' objects; when none filled it,
// the first that wrote it blank gives that. node is the field's place in mergeSkips, nil off it;
// dst there already holds an object when retained text under it was taken, and then every report's
// object adds to it.
func (m *merger) fill(dst reflect.Value, f jsonField, col []reflect.Value, at []int, node *mergePath) {
	if node != nil && !dst.IsZero() {
		m.combine(dst, col, at, node)
		return
	}
	blank := -1
	for c, value := range col {
		switch fillStateOf(value, f, node) {
		case stateFilled:
			if at != nil {
				m.added[at[c]] = true
				at = at[c:]
			}
			m.take(dst, col[c:], at, node)
			return
		case stateBlank:
			if blank < 0 {
				blank = c
			}
		}
	}
	if blank >= 0 {
		m.take(dst, col[blank:blank+1], nil, node)
	}
}

// take sets dst to col[0]: whole, or, when it is an object, combined key by key with the objects
// of col after it.
func (m *merger) take(dst reflect.Value, col []reflect.Value, at []int, node *mergePath) {
	head := objectOf(col[0])
	if !head.IsValid() || len(col) == 1 && head.Kind() == reflect.Map {
		// A value, or one map: nothing to combine, and nothing in it the JSON leaves out.
		dst.Set(col[0])
		return
	}
	m.combine(dst, col, at, node)
}

// combine adds to dst, key by key, the objects among col.
func (m *merger) combine(dst reflect.Value, col []reflect.Value, at []int, node *mergePath) {
	base, baseAt := len(m.values), len(m.ats)
	for c, value := range col {
		if object := objectOf(value); object.IsValid() {
			m.values = append(m.values, object)
			if at != nil {
				m.ats = append(m.ats, at[c])
			}
		}
	}
	objects := m.values[base:]
	var objectAt []int
	if at != nil {
		objectAt = m.ats[baseAt:]
	}
	switch {
	case len(objects) == 0:
	case objects[0].Kind() == reflect.Map:
		m.combineMaps(dst, objects, objectAt)
	default:
		if dst.Kind() == reflect.Pointer {
			if dst.IsNil() {
				dst.Set(reflect.New(dst.Type().Elem()))
			}
			dst = dst.Elem()
		}
		for _, f := range jsonTypeOf(dst.Type()).fields {
			child := node.child(f.name)
			if child != nil && child.leaf {
				continue
			}
			fieldBase := len(m.values)
			for _, object := range objects {
				m.values = append(m.values, object.Field(f.index))
			}
			m.fill(dst.Field(f.index), f, m.values[fieldBase:], objectAt, child)
			m.values = m.values[:fieldBase]
		}
	}
	m.values, m.ats = m.values[:base], m.ats[:baseAt]
}

// combineMaps sets dst to a new map holding every key of objects, each filled from the objects that
// hold it.
func (m *merger) combineMaps(dst reflect.Value, objects []reflect.Value, at []int) {
	t := objects[0].Type()
	out := reflect.MakeMapWithSize(t, objects[0].Len())
	for i, object := range objects {
		iter := object.MapRange()
		for iter.Next() {
			key := iter.Key()
			if out.MapIndex(key).IsValid() {
				continue
			}
			base, baseAt := len(m.values), len(m.ats)
			for j := i; j < len(objects); j++ {
				if value := objects[j].MapIndex(key); value.IsValid() {
					m.values = append(m.values, value)
					if at != nil {
						m.ats = append(m.ats, at[j])
					}
				}
			}
			var valueAt []int
			if at != nil {
				valueAt = m.ats[baseAt:]
			}
			value := reflect.New(t.Elem()).Elem()
			m.fill(value, jsonField{}, m.values[base:], valueAt, nil)
			out.SetMapIndex(key, value)
			m.values, m.ats = m.values[:base], m.ats[:baseAt]
		}
	}
	dst.Set(out)
}

// fillState is what a report's JSON holds of a field.
type fillState uint8

const (
	stateAbsent fillState = iota // left out
	stateBlank                   // written empty (jsonBlank): another report fills it
	stateFilled                  // a value, 0 and false included
)

// fillStateOf is what a report's JSON holds of field f, value in the report. node is the field's
// place in mergeSkips: an object on the way to retained text is held without its text, and left
// out when nothing else is in it.
func fillStateOf(value reflect.Value, f jsonField, node *mergePath) fillState {
	if f.omitted(value) {
		return stateAbsent
	}
	if node != nil && !node.leaf {
		if object := objectOf(value); object.IsValid() && object.Kind() == reflect.Struct {
			keys, blank := 0, true
			for _, inner := range jsonTypeOf(object.Type()).fields {
				child := node.child(inner.name)
				if child != nil && child.leaf {
					continue
				}
				switch fillStateOf(object.Field(inner.index), inner, child) {
				case stateAbsent:
					continue
				case stateFilled:
					blank = false
				}
				keys++
			}
			switch {
			case keys == 0:
				return stateAbsent
			case blank:
				return stateBlank
			}
			return stateFilled
		}
	}
	if jsonBlank(value) {
		return stateBlank
	}
	return stateFilled
}

// objectOf is the object value holds in its JSON, which the merge combines key by key: a struct or
// a string-keyed map, through a pointer, or a map[string]interface{} in an interface, as decoded
// JSON holds one. It is the zero Value for anything else, which is taken whole: a value, an array,
// null, a type that writes its own JSON, an interface holding a typed struct.
func objectOf(value reflect.Value) reflect.Value {
	switch value.Kind() {
	case reflect.Pointer:
		if value.IsNil() || writesOwnJSON(value) {
			return reflect.Value{}
		}
		value = value.Elem()
	case reflect.Interface:
		if value.IsNil() {
			return reflect.Value{}
		}
		if value = value.Elem(); value.Type() != genericMapType || value.IsNil() {
			return reflect.Value{}
		}
		return value
	}
	switch value.Kind() {
	case reflect.Struct:
		if !writesOwnJSON(value) {
			return value
		}
	case reflect.Map:
		if !value.IsNil() && value.Type().Key().Kind() == reflect.String && !writesOwnJSON(value) {
			return value
		}
	}
	return reflect.Value{}
}

// jsonBlank reports a field no report filled: its JSON is null, blank text, or an object or array
// of nothing. 0 and false are values: a writer leaves out a zero it has no value for (omitempty),
// so one it wrote -- exit_code 0, required false -- is what it saw.
func jsonBlank(value reflect.Value) bool {
	for {
		if !value.IsValid() {
			return true
		}
		switch value.Kind() {
		case reflect.Pointer, reflect.Interface, reflect.Map, reflect.Slice:
			if value.IsNil() {
				return true
			}
		}
		if writesOwnJSON(value) {
			return marshaledBlank(value)
		}
		if value.Kind() != reflect.Pointer && value.Kind() != reflect.Interface {
			break
		}
		value = value.Elem()
	}
	switch value.Kind() {
	case reflect.String:
		// encoding/json writes a json.Number, even an empty one, as a number.
		return value.Type() != jsonNumberType && strings.TrimSpace(value.String()) == ""
	case reflect.Slice, reflect.Array:
		return value.Len() == 0
	case reflect.Map:
		iter := value.MapRange()
		for iter.Next() {
			if !jsonBlank(iter.Value()) {
				return false
			}
		}
		return true
	case reflect.Struct:
		for _, f := range jsonTypeOf(value.Type()).fields {
			if inner := value.Field(f.index); !f.omitted(inner) && !jsonBlank(inner) {
				return false
			}
		}
		return true
	}
	return false
}

// marshaledBlank is jsonBlank for a value that writes its own JSON, read from what it writes. A
// value that cannot be written is blank, as nothing of it reaches a reader.
func marshaledBlank(value reflect.Value) bool {
	if value.Kind() != reflect.Pointer && !jsonTypeOf(value.Type()).marshals {
		value = value.Addr()
	}
	data, err := json.Marshal(value.Interface())
	var decoded interface{}
	if err != nil || json.Unmarshal(data, &decoded) != nil {
		return true
	}
	return jsonBlank(reflect.ValueOf(decoded))
}

// jsonNumberType is json.Number, which encoding/json writes as a number.
var jsonNumberType = reflect.TypeFor[json.Number]()

// jsonField is a struct field as encoding/json writes it.
type jsonField struct {
	index     int
	name      string
	omitEmpty bool
	omitZero  bool
}

// omitted reports that encoding/json leaves value, the field's, out.
func (f jsonField) omitted(value reflect.Value) bool {
	return f.omitEmpty && isEmptyJSONValue(value) || f.omitZero && value.IsZero()
}

// jsonType is what the merge needs of a type's JSON, worked out once per type.
type jsonType struct {
	fields []jsonField // a struct's fields encoding/json writes, in order
	// marshals reports that the type writes its own JSON, and marshalsAddr that a pointer to it
	// does, which encoding/json uses where the value is addressable.
	marshals, marshalsAddr bool
}

var jsonTypes sync.Map // reflect.Type -> *jsonType

func jsonTypeOf(t reflect.Type) *jsonType {
	if cached, ok := jsonTypes.Load(t); ok {
		return cached.(*jsonType)
	}
	info := &jsonType{marshals: t.Implements(jsonMarshalerType) || t.Implements(textMarshalerType)}
	if t.Kind() != reflect.Pointer && t.Kind() != reflect.Interface {
		pointer := reflect.PointerTo(t)
		info.marshalsAddr = pointer.Implements(jsonMarshalerType) || pointer.Implements(textMarshalerType)
	}
	if t.Kind() == reflect.Struct {
		for i := range t.NumField() {
			field := t.Field(i)
			tag := field.Tag.Get("json")
			if tag == "-" || !field.IsExported() {
				continue
			}
			name, options, _ := strings.Cut(tag, ",")
			if name == "" {
				name = field.Name
			}
			info.fields = append(info.fields, jsonField{
				index:     i,
				name:      name,
				omitEmpty: hasJSONOption(options, "omitempty"),
				omitZero:  hasJSONOption(options, "omitzero"),
			})
		}
	}
	cached, _ := jsonTypes.LoadOrStore(t, info)
	return cached.(*jsonType)
}

// jsonFieldNamed is the field of struct type t that encoding/json writes as name.
func jsonFieldNamed(t reflect.Type, name string) jsonField {
	for _, f := range jsonTypeOf(t).fields {
		if f.name == name {
			return f
		}
	}
	panic("asymptoteobserve: " + t.String() + " has no JSON field " + name)
}

// writesOwnJSON reports that encoding/json writes value with its own MarshalJSON or MarshalText.
func writesOwnJSON(value reflect.Value) bool {
	info := jsonTypeOf(value.Type())
	return info.marshals || info.marshalsAddr && value.CanAddr()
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

// methodRank is method's place in collectionMethods, the merge's preference; a method outside it
// ranks after every defined one.
func methodRank(method string) int {
	if i := slices.Index(collectionMethods, method); i >= 0 {
		return i
	}
	return len(collectionMethods)
}

// reportTime is the instant a report names, zero when it names none.
func reportTime(e Event) time.Time {
	t, err := ParseTimestamp(e.Timestamp)
	if err != nil {
		return time.Time{}
	}
	return t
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
