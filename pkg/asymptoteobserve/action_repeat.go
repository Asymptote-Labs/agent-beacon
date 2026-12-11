package asymptoteobserve

import (
	"bytes"
	"encoding/json"
	"strings"
)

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
// call, whether it carries the result (reportsResult) -- one key per prompt, per phase of an
// approval, and per phase and per file a call touched. It repeats when a line from another capture
// path had its key first. A second line from the same path is a report of its own (a runtime's
// next call under a reused id is told apart by the grouper; a prompt or call its runtime names no
// action for has no key, and neither does an approval under a reused call id, which the grouper
// cannot tell apart).
//
// Writers apply the same filter to the log's tail when they append a line, and mark a repeat
// event.repeat (ScreenEndpointLine), so a consumer that cannot follow the log in order -- the packs
// that forward it off-device, Beacon Cloud's forwarder -- drops marked lines instead of keeping
// state of its own.
type RepeatFilter struct {
	grouper *ActionGrouper
	// state holds, per repeat key, the capture path that reported it first.
	state PhaseState
}

// NewRepeatFilter is a filter at the start of a log.
func NewRepeatFilter() *RepeatFilter {
	return newRepeatFilter(newMemoryPhaseState())
}

// newRepeatFilter is a filter that remembers what it was given in state, shared with its grouper.
func newRepeatFilter(state PhaseState) *RepeatFilter {
	return &RepeatFilter{grouper: newActionGrouper(state), state: state}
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
	key, _, repeat := f.check(event)
	return key, repeat
}

// check is Check, and the action the line reports (ActionGrouper), for a line it compares.
func (f *RepeatFilter) check(event Event) (key string, name actionName, repeat bool) {
	if _, compared := RepeatScope(event); !compared {
		return "", actionName{}, false
	}
	name = f.grouper.named(event)
	if name.kind != ActionKindToolCall && name.kind != ActionKindPrompt && name.kind != ActionKindApproval {
		return "", actionName{}, false
	}
	var session, path string
	if event.Session != nil {
		session = jsonFieldString(event.Session.ID)
	}
	if event.File != nil {
		path = jsonFieldString(event.File.Path)
	}
	key = name.id + "\x00" + strings.ToLower(jsonFieldString(event.Event.Action)) + "\x00" + session + "\x00" + path
	if reportsResult(toolReportOf(event)) {
		key += "\x00result"
	}
	method := event.Harness.CollectionMethod
	first, seen := f.state.RepeatFirst(key)
	if !seen {
		f.state.SetRepeatFirst(key, method)
	}
	return key, name, seen && first != method
}

// RepeatScope is the partition a RepeatFilter compares event's line within, and false for a line it
// never compares: one that reports neither a prompt nor a phase of a tool call or an approval,
// names no id for it, or is an approval under a call id its runtime reuses. The filter compares a
// line only with lines of the same prompt id or the same call id -- every action a key names is
// named by one -- so a reader that cannot replay the whole log (the dashboard's history) gives the
// filter a partition's earlier lines the first time it meets it.
func RepeatScope(event Event) (string, bool) {
	if strings.EqualFold(jsonFieldString(event.Event.Action), "prompt.submitted") {
		if event.Prompt == nil {
			return "", false
		}
		id := jsonFieldString(event.Prompt.ID)
		return "prompt\x00" + id, id != ""
	}
	phase, ok := phaseOf(event.Event.Action)
	if !ok {
		return "", false
	}
	if phase.kind == ActionKindApproval && actionCallIDTrust(event.Harness.Name) == callIDsReused {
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

// repeatCandidate is line decoded, and true, when a RepeatFilter would compare it: it reports a
// prompt, an approval or a phase of a tool call under an id (RepeatScope), and no writer marked it a
// repeat already. A line that holds neither a prompt.submitted nor a gen_ai.tool.call block cannot
// be one, and is not decoded.
func repeatCandidate(line []byte) (Event, bool) {
	if !containsFold(line, "prompt.submitted") && !bytes.Contains(line, []byte(`"call":{`)) {
		return Event{}, false
	}
	var event Event
	if json.Unmarshal(line, &event) != nil || event.Event.Repeat {
		return Event{}, false
	}
	_, compared := RepeatScope(event)
	return event, compared
}

// repeatsTail reports whether event repeats another capture path's report in the log's tail: what
// a RepeatFilter given each earlier line of event's partition (RepeatScope), in order, says of it.
// A line can only share the partition when it holds its prompt or call id, so lines without the
// id's bytes are skipped undecoded, as dedupeSessionNeedle and mayDuplicate skip them.
func repeatsTail(tail []byte, event Event) bool {
	scope, _ := RepeatScope(event)
	needle := dedupeSessionNeedle(strings.TrimPrefix(scope, "prompt\x00"))
	filter := NewRepeatFilter()
	for _, line := range bytes.Split(tail, []byte{'\n'}) {
		if len(line) == 0 || needle != nil && !bytes.Contains(line, needle) &&
			!bytes.Contains(line, []byte(`\u`)) && !bytes.Contains(line, []byte(`\/`)) {
			continue
		}
		var earlier Event
		if json.Unmarshal(line, &earlier) != nil {
			continue
		}
		if s, ok := RepeatScope(earlier); ok && s == scope {
			filter.Check(earlier)
		}
	}
	_, repeat := filter.Check(event)
	return repeat
}

// markRepeat is line with event.repeat set, and false when it cannot be marked within
// DefaultMaxEventBytes.
//
// The line is the writer's own encoding, which the mark keeps: event.repeat goes last in the event
// block, where both encodings a line can have put it -- EventInfo's, whose last field it is, and the
// sorted keys of a line FitEventLine cut down -- so a marked line is the line its writer would have
// encoded with the field set. An event.id derived from the line's content is derived again over
// the marked line with the id absent, the way FitEventLine stamps one, and goes back where it was,
// so it still names the line it is on; an id the line's content did not derive (a call-keyed id,
// which the mark leaves unchanged anyway, or one a writer keyed itself) is kept. A line at the size
// limit is written unmarked rather than cut: losing its content to the mark would be the worse
// trade.
func markRepeat(line []byte) ([]byte, bool) {
	body := bytes.TrimRight(line, "\n")
	// The mark only lengthens a line, so one already past the limit can never be written marked.
	if len(body) > DefaultMaxEventBytes {
		return nil, false
	}
	_, start, end, ok := objectMember(body, "event")
	if !ok || body[start] != '{' {
		return nil, false
	}
	block := body[start:end]
	// rest is the block without its id member, which goes back in at idAt.
	rest, idAt, idLast := block, -1, false
	var id string
	if keyStart, valueStart, valueEnd, ok := objectMember(block, "id"); ok {
		if json.Unmarshal(block[valueStart:valueEnd], &id) != nil {
			return nil, false
		}
		cutStart, cutEnd := keyStart, valueEnd
		if block[cutEnd] == ',' {
			cutEnd++
		} else if block[cutStart-1] == ',' {
			cutStart--
			idLast = true
		}
		rest = append(append([]byte(nil), block[:cutStart]...), block[cutEnd:]...)
		idAt = cutStart
	}
	marked := append([]byte(nil), rest[:len(rest)-1]...)
	if len(rest) > 2 {
		marked = append(marked, ',')
	}
	marked = append(marked, `"repeat":true}`...)
	splice := func(block []byte) []byte {
		out := append([]byte(nil), body[:start]...)
		out = append(out, block...)
		return append(out, body[end:]...)
	}
	out := splice(marked)
	if idAt >= 0 {
		if EventIDForLine(splice(rest)) == id {
			id = EventIDForLine(out)
		}
		quoted, err := json.Marshal(id)
		if err != nil {
			return nil, false
		}
		// The id is never last once event.repeat follows it: a last member is written back with
		// the comma before it, any other with the comma after.
		member := append(append([]byte(`"id":`), quoted...), ',')
		if idLast {
			member = append([]byte(`,"id":`), quoted...)
		}
		withID := append(append(append([]byte(nil), marked[:idAt]...), member...), marked[idAt:]...)
		out = splice(withID)
	}
	if len(out) > DefaultMaxEventBytes {
		return nil, false
	}
	return append(out, line[len(body):]...), true
}

// objectMember is where the member key of object, a compact JSON object, starts, and where its
// value starts and ends.
func objectMember(object []byte, key string) (keyStart, valueStart, valueEnd int, ok bool) {
	dec := json.NewDecoder(bytes.NewReader(object))
	if open, err := dec.Token(); err != nil || open != json.Delim('{') {
		return 0, 0, 0, false
	}
	for dec.More() {
		before := int(dec.InputOffset())
		name, err := dec.Token()
		if err != nil {
			return 0, 0, 0, false
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return 0, 0, 0, false
		}
		if name != key {
			continue
		}
		if object[before] == ',' {
			before++
		}
		end := int(dec.InputOffset())
		return before, end - len(value), end, object[before] == '"'
	}
	return 0, 0, 0, false
}
