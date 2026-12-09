package asymptoteobserve

import "strings"

// RepeatFilter tells a reader that lists or counts the log's lines which lines repeat a report it
// has already read: another capture path's report of the same prompt, or of the same phase of the
// same tool call -- the hook's, the export's and the transcript's prompt.submitted of one prompt,
// or the hook's and the transcript's command.executed of one Bash call.
//
// Writers append every report, so the action layer can merge what each path saw (Project). A
// reader that shows one line per report reads through a RepeatFilter, in append order, and sees
// each such report once: the first written.
//
// A line is compared by its repeat key: the action it reports (as ActionGrouper names it), its
// event.action, its session.id, its file.path, and, for an action that names either phase of a
// call, whether it carries the result (reportsResult) -- one key per prompt, and per phase and per
// file a call touched. It repeats when a line from another capture path had its key first. A
// second line from the same path is a report of its own (a runtime's next call under a reused id
// is told apart by the grouper; a prompt or call its runtime names no action for has no key). The
// packs that forward the log off-device compare the same fields of the stamped action.id
// (report-once.toml in the CLI's siempack), and differ only where they cannot follow a log in
// order: they fold a path's own second line, and leave every tool call line of a runtime whose
// call ids are reused, which writers do not stamp.
type RepeatFilter struct {
	grouper *ActionGrouper
	// first is, per repeat key, the capture path that reported it first.
	first map[string]string
}

// NewRepeatFilter is a filter at the start of a log.
func NewRepeatFilter() *RepeatFilter {
	return &RepeatFilter{grouper: NewActionGrouper(), first: map[string]string{}}
}

// Repeats reports whether event repeats a report the filter has already been given. Give it every
// line of the log, oldest first.
func (f *RepeatFilter) Repeats(event Event) bool {
	_, repeat := f.Check(event)
	return repeat
}

// Check is Repeats, and the repeat key event is compared under ("" for a line the filter does not
// compare): a repeat and the report it repeats share it.
func (f *RepeatFilter) Check(event Event) (string, bool) {
	if _, compared := RepeatScope(event); !compared {
		return "", false
	}
	view, kind := f.grouper.named(event)
	if kind != ActionKindToolCall && kind != ActionKindPrompt {
		return "", false
	}
	var session, path string
	if event.Session != nil {
		session = jsonFieldString(event.Session.ID)
	}
	if event.File != nil {
		path = jsonFieldString(event.File.Path)
	}
	key := view + "\x00" + strings.ToLower(jsonFieldString(event.Event.Action)) + "\x00" + session + "\x00" + path
	if reportsResult(toolReportOf(event)) {
		key += "\x00result"
	}
	method := event.Harness.CollectionMethod
	first, seen := f.first[key]
	if !seen {
		f.first[key] = method
	}
	return key, seen && first != method
}

// RepeatScope is the partition a RepeatFilter compares event's line within, and false for a line it
// never compares: one that reports neither a prompt nor a phase of a tool call, or names no id for
// it. The filter compares a line only with lines of the same prompt id or the same call id --
// every action a key names is named by one -- so a reader that cannot replay the whole log (the
// dashboard's history) gives the filter a partition's earlier lines the first time it meets it.
func RepeatScope(event Event) (string, bool) {
	if strings.EqualFold(jsonFieldString(event.Event.Action), "prompt.submitted") {
		if event.Prompt == nil {
			return "", false
		}
		id := jsonFieldString(event.Prompt.ID)
		return "prompt\x00" + id, id != ""
	}
	phase, ok := phaseOf(event.Event.Action)
	if !ok || phase.kind != ActionKindToolCall {
		return "", false
	}
	id := jsonFieldString(ToolCallID(&event))
	return id, id != ""
}

// reportsResult reports a line whose event.action names either phase of a call (dualPhase) that
// carries what only a finished call has. Every other action names one phase by itself, so it
// splits no key: paths differ in which of a result's parts they carry (a diff, an exit code), not
// in its phase.
func reportsResult(r toolReport) bool {
	return r.dualPhase() && r.evidence()
}
