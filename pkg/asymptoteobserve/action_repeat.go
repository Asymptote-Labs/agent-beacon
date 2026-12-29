package asymptoteobserve

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"
	"time"
)

// repeatFilter is how a PhaseProjector tells which reports repeat one it has already placed:
// another capture path's report of the same prompt, of the same phase of the same tool call, or of
// the same reply -- the hook's, the export's and the transcript's prompt.submitted of one prompt,
// the hook's and the transcript's command.executed of one Bash call, or the export's and the
// transcript's agent.message of one request. A repeat joins the phase its first report started;
// every other report starts one.
//
// Writers append every report, so the action layer can merge what each path saw (Project). A
// reader that shows one line per phase reads the log's phases (ProjectPhases), or places its
// lines in append order (PhaseProjector) and lists the ones that start a phase: the first
// written.
//
// A line is compared by its repeat key: the action it reports (as ActionGrouper names it), its
// event.action, its session.id, its file.path, and, for an action that names either phase of a
// call, whether it carries the result (reportsResult) -- one key per prompt, per reply, per phase of
// an approval, and per phase and per file a call touched. It repeats when a line from another capture
// path had its key first. A second line from the same path is a report of its own (a runtime's
// next call under a reused id is told apart by its uid or by the grouper; a prompt or call its
// runtime names no action for has no key, unless its runtime names its prompts by their text and
// submit time (promptTextKey) or pairs them by their text (checkPrompt), and neither does an
// approval under a reused call id that no uid names, which the grouper cannot tell apart).
//
// Writers apply the same filter to the log's tail when they append a line, and mark a repeat
// event.repeat (ScreenEndpointLine), so a consumer that cannot follow the log in order -- the packs
// that forward it off-device, Beacon Cloud's forwarder -- drops marked lines instead of keeping
// state of its own. A session sync writes reports of what its runtime's live paths reported long
// before, past any tail, so it applies the filter to the whole log first (LogRepeats).
type repeatFilter struct {
	grouper *ActionGrouper
	// state holds, per repeat key, the capture path that reported it first.
	state PhaseState
}

// newRepeatFilter is a filter that remembers what it was given in state, shared with its grouper.
func newRepeatFilter(state PhaseState) *repeatFilter {
	return &repeatFilter{grouper: newActionGrouper(state), state: state}
}

// check is the repeat key event is compared under ("" for a line the filter does not compare), a
// second key the phase it starts answers to (also, PhasePlace.Also), the action the line reports
// (ActionGrouper), and whether it repeats a report already given: a repeat and the report it repeats
// share the key. Give it every line of the log, oldest first.
func (f *repeatFilter) check(event Event) (key, also string, name actionName, repeat bool) {
	if _, compared := repeatScope(event); !compared {
		return "", "", actionName{}, false
	}
	name = f.grouper.named(event)
	method := event.Harness.CollectionMethod
	if contractOf(&event).promptMatch.enabled && strings.EqualFold(jsonFieldString(event.Event.Action), "prompt.submitted") {
		return f.checkPrompt(event, name, method)
	}
	if name.kind == ActionKindReply || (name.kind == "" && stopReply(&event)) {
		return f.checkReply(event, name, method)
	}
	if name.kind == ActionKindModelRequest {
		key = modelRequestRepeatKey(name, event)
		first, seen := f.state.RepeatFirst(key)
		if !seen {
			f.state.SetRepeatFirst(key, method)
		}
		return key, "", name, seen && first != method
	}
	switch name.kind {
	case ActionKindToolCall, ActionKindPrompt, ActionKindApproval:
		key = repeatKey(name, event)
	case "":
		key = promptTextKey(&event)
	}
	if key == "" {
		return "", "", actionName{}, false
	}
	first, seen := f.state.RepeatFirst(key)
	if !seen {
		f.state.SetRepeatFirst(key, method)
	}
	return key, "", name, seen && first != method
}

// checkReply is check for a reply: one its request names (name), or the reply a turn's Stop hook
// reports, which names no request (stopReply).
//
// The Stop reply is the turn's last reply again, so a reply's phase answers to its text as well
// (replyTextKey): a reply that starts a phase registers its text as also, and a later report that
// no key of its own places joins the phase another path's report of the same text started -- the
// Stop reply after the export's, or the export's and the transcript's after the Stop's. A key a
// phase was started under is compared first, so a later request's copy joins its own phase even
// when an earlier reply said the same words.
func (f *repeatFilter) checkReply(event Event, name actionName, method string) (key, also string, _ actionName, repeat bool) {
	text := replyTextKey(&event)
	if name.kind == ActionKindReply {
		key = repeatKey(name, event)
		if first, seen := f.state.RepeatFirst(key); seen {
			return key, "", name, first != method
		}
	}
	if text != "" {
		if first, seen := f.state.RepeatFirst(text); seen && first != method {
			return text, "", name, true
		}
	}
	if key == "" {
		// A Stop reply that no other path's report of its text came before: it starts the phase
		// the others join, under its text.
		if text == "" {
			return "", "", actionName{}, false
		}
		key, text = text, ""
	}
	f.state.SetRepeatFirst(key, method)
	if text != "" {
		if _, seen := f.state.RepeatFirst(text); !seen {
			f.state.SetRepeatFirst(text, method)
			also = text
		}
	}
	return key, also, name, false
}

// checkPrompt is check for a prompt of a runtime some of whose paths name a prompt by no id the
// others share (promptMatch). A prompt its id names is compared under it first; one it does not
// place joins the phase another path's report of the same text started, when the two were made
// close enough together and do not name different prompts.
//
// Each report of a text that starts a phase takes the text's next slot, a key of its own that says
// which path reported it, when, and under what prompt id. A path's report joins the oldest slot it
// matches and has not joined before, so each slot stands for one prompt.
func (f *repeatFilter) checkPrompt(event Event, name actionName, method string) (key, also string, _ actionName, repeat bool) {
	id := ""
	if name.kind == ActionKindPrompt {
		key, id = repeatKey(name, event), jsonFieldString(event.Prompt.ID)
		if first, seen := f.state.RepeatFirst(key); seen {
			return key, "", name, first != method
		}
		// An earlier report under this id joined a slot by its text.
		if slot, seen := f.state.RepeatFirst(key + "\x00slot"); seen {
			first, _ := f.state.RepeatFirst(slot)
			return slot, "", name, first != method
		}
	}
	text := promptMatchKey(&event)
	if text == "" {
		if key == "" {
			return "", "", actionName{}, false
		}
		f.state.SetRepeatFirst(key, method)
		return key, "", name, false
	}
	at, match := reportTime(event), contractOf(&event).promptMatch
	count, _ := f.state.RepeatFirst(text)
	slots, _ := strconv.Atoi(count)
	for i := max(1, slots-promptSlotsCompared+1); i <= slots; i++ {
		slot := promptSlot(text, i)
		first, _ := f.state.RepeatFirst(slot)
		if _, joined := f.state.RepeatFirst(slot + "\x00by\x00" + method); joined || first == method {
			continue
		}
		slotAt, _ := f.state.RepeatFirst(slot + "\x00at")
		ms, err := strconv.ParseInt(slotAt, 10, 64)
		slotID, _ := f.state.RepeatFirst(slot + "\x00id")
		if err != nil || id != "" && slotID != "" && id != slotID || !match.samePrompt(first, time.UnixMilli(ms), method, at) {
			continue
		}
		f.state.SetRepeatFirst(slot+"\x00by\x00"+method, method)
		if id != "" {
			f.state.SetRepeatFirst(slot+"\x00id", id)
			f.state.SetRepeatFirst(key+"\x00slot", slot)
		}
		return slot, "", name, true
	}
	slot := promptSlot(text, slots+1)
	f.state.SetRepeatFirst(text, strconv.Itoa(slots+1))
	f.state.SetRepeatFirst(slot, method)
	f.state.SetRepeatFirst(slot+"\x00at", strconv.FormatInt(at.UnixMilli(), 10))
	if key == "" {
		return slot, "", name, false
	}
	f.state.SetRepeatFirst(slot+"\x00id", id)
	f.state.SetRepeatFirst(key, method)
	return key, slot, name, false
}

// promptSlotsCompared bounds how many earlier prompts of one text a report is compared with, for a
// session that is sent the same prompt over and over.
const promptSlotsCompared = 64

func promptSlot(text string, n int) string {
	return text + "\x00#" + strconv.Itoa(n)
}

// promptMatchPrefix begins every key a prompt is compared under by its text and time (checkPrompt).
const promptMatchPrefix = "prompt-match\x00"

// promptMatchKey names a prompt's text within its session (checkPrompt): the hash of the text with
// all white space taken out, since each path trims it its own way. "" for a line that keeps no text
// or no time.
func promptMatchKey(event *Event) string {
	// A Copilot runtime prompt an older exporter wrote in its transformed form names the same text.
	text := strings.Join(strings.Fields(CopilotPromptFor(event.Harness.Name, PromptText(*event))), "")
	if text == "" || event.Session == nil || reportTime(*event).IsZero() {
		return ""
	}
	session := jsonFieldString(event.Session.ID)
	if session == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(text))
	return promptMatchPrefix + session + "\x00" + hex.EncodeToString(sum[:16])
}

// modelRequestRepeatKey is one key for every report of one model request in a session: a plugin's
// response-completed event and the session sync's token.usage are the same request, even though the
// event.action spelling differs.
func modelRequestRepeatKey(name actionName, event Event) string {
	var session string
	if event.Session != nil {
		session = jsonFieldString(event.Session.ID)
	}
	return name.id + "\x00model_request\x00" + session
}

// repeatKey is the key a report of name is compared under: the action, its event.action, its
// session.id, its file.path, and whether it carries a call's result (reportsResult).
func repeatKey(name actionName, event Event) string {
	var session, path string
	if event.Session != nil {
		session = jsonFieldString(event.Session.ID)
	}
	if event.File != nil {
		path = jsonFieldString(event.File.Path)
	}
	key := name.id + "\x00" + strings.ToLower(jsonFieldString(event.Event.Action)) + "\x00" + session + "\x00" + path
	if reportsResult(toolReportOf(event)) {
		key += "\x00result"
	}
	return key
}

// stopReply reports the reply a runtime's hook reports when its turn stops, naming no request:
// Claude Code's Stop hook gives the turn's final reply as last_assistant_message. Only a runtime
// whose replies are named by their request (actionContract.replies) has one to join it to.
func stopReply(event *Event) bool {
	return contractOf(event).replies && strings.EqualFold(jsonFieldString(event.Event.Action), "agent.message") &&
		strings.EqualFold(event.Harness.CollectionMethod, CollectionMethodHook) &&
		(event.GenAI == nil || event.GenAI.Response == nil || jsonFieldString(event.GenAI.Response.ID) == "")
}

// replyTextKey is the key a reply's text is compared under (checkReply): the account's session and
// the hash of the text with all white space taken out, since each path joins a reply's blocks its
// own way. "" when the line keeps no text, as a log written without content retention does.
func replyTextKey(event *Event) string {
	text := strings.Join(strings.Fields(RetainedOutputText(event.GenAI, GenAIPartTypeText)), "")
	if text == "" || event.Session == nil {
		return ""
	}
	sum := sha256.Sum256([]byte(text))
	return replyTextPrefix + jsonFieldString(event.User.UID) + "\x00" + jsonFieldString(event.Session.ID) + "\x00" + hex.EncodeToString(sum[:16])
}

// replyTextPrefix begins every replyTextKey.
const replyTextPrefix = "reply-text\x00"

// promptTextKey is the key a prompt is compared under when its runtime names its prompts by what was
// typed and when (actionContract.promptTexts): its session, the millisecond it was submitted, and
// the hash of its text with all white space taken out, since each path trims and joins the typed
// blocks its own way. The time is what tells apart two prompts of one text ("yes", "continue"), so
// each report matches only another path's report of the same prompt, however much of the session
// the check can see: one whose counterpart it cannot see is kept. "" for any other line, and for a
// prompt whose line keeps no text or no time, as a log written without content retention does.
func promptTextKey(event *Event) string {
	if !contractOf(event).promptTexts || event.Session == nil {
		return ""
	}
	session := jsonFieldString(event.Session.ID)
	// A Copilot runtime prompt an older exporter wrote in its transformed form names the same text.
	text := strings.Join(strings.Fields(CopilotPromptFor(event.Harness.Name, PromptText(*event))), "")
	submitted := reportTime(*event)
	if session == "" || text == "" || submitted.IsZero() {
		return ""
	}
	sum := sha256.Sum256([]byte(text))
	return "prompt-text\x00" + session + "\x00" + strconv.FormatInt(submitted.UnixMilli(), 10) + "\x00" + hex.EncodeToString(sum[:16])
}

// repeatScope is the partition a repeatFilter compares event's line within, and false for a line it
// never compares: one that reports neither a prompt, a reply nor a phase of a tool call or an
// approval, names no id for it, or is an approval under a call id its runtime reuses that no uid
// names (callNeedsOccurrence). The filter compares a line only with lines of the same prompt id,
// session's replies or call id -- every action a key names is named by one, and a turn's Stop reply
// joins a reply of its session -- or, for a runtime whose prompts are compared by their text
// (promptTexts, promptMatch), with the prompts of its session.
func repeatScope(event Event) (string, bool) {
	action := jsonFieldString(event.Event.Action)
	if strings.EqualFold(action, "prompt.submitted") {
		if contractOf(&event).promptTexts {
			if event.Session == nil {
				return "", false
			}
			return "prompt-text\x00" + jsonFieldString(event.Session.ID), promptTextKey(&event) != ""
		}
		if event.Prompt == nil {
			return "", false
		}
		id := jsonFieldString(event.Prompt.ID)
		if contractOf(&event).promptMatch.enabled && event.Session != nil && jsonFieldString(event.Session.ID) != "" {
			return promptMatchPrefix + jsonFieldString(event.Session.ID), id != "" || promptMatchKey(&event) != ""
		}
		return "prompt\x00" + id, id != ""
	}
	if replyAction(action) {
		if event.Session == nil {
			return "", false
		}
		session := jsonFieldString(event.Session.ID)
		named := event.GenAI != nil && event.GenAI.Response != nil && jsonFieldString(event.GenAI.Response.ID) != ""
		return "reply\x00" + session, session != "" && (named || stopReply(&event))
	}
	if event.GenAI != nil && event.GenAI.Response != nil && event.GenAI.Usage != nil {
		id := jsonFieldString(event.GenAI.Response.ID)
		return "request\x00" + id, id != ""
	}
	phase, ok := phaseOf(event.Event.Action)
	if !ok {
		return "", false
	}
	if phase.kind == ActionKindApproval && callNeedsOccurrence(&event) {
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

// repeatCandidate is line decoded, and true, when a repeatFilter would compare it (repeatLine) and
// no writer marked it a repeat already.
func repeatCandidate(line []byte) (Event, bool) {
	event, compared := repeatLine(line)
	return event, compared && !event.Event.Repeat
}

// repeatLine is line decoded, and true, when a repeatFilter would compare it: it reports a prompt, a
// reply, a model request, an approval or a phase of a tool call under an id (repeatScope). A line
// that holds none of those ids is not decoded.
func repeatLine(line []byte) (Event, bool) {
	if !containsFold(line, "prompt.submitted") && !containsFold(line, "agent.message") && !bytes.Contains(line, []byte(`"response":{`)) && !bytes.Contains(line, []byte(`"call":{`)) {
		return Event{}, false
	}
	var event Event
	if json.Unmarshal(line, &event) != nil {
		return Event{}, false
	}
	_, compared := repeatScope(event)
	return event, compared
}

// LogRepeats is the repeat check ScreenEndpointLine makes, over a whole log rather than its tail,
// for a writer whose lines repeat reports far older than the tail holds: a session sync, which reads
// a runtime's store minutes or days after its live paths reported the same prompts and calls. It is
// given the log's lines once, oldest first (Read), then each event its writer appends, in order
// (Repeats). A line it misses -- one another writer appends meanwhile -- is left to
// ScreenEndpointLine, which still compares each line with the tail.
//
// It marks only a report the other path's report names alike: by an id both paths give the prompt,
// call, approval or reply, by a prompt's text and submit time (promptTextKey), or by a prompt's text
// and a time close enough to be the same prompt's (checkPrompt). Two joins
// rest on counting or on text across turns, where one report a path missed would make the whole
// log pair the wrong reports and a forwarder drop a report nothing else sent: a call or approval of
// a reused call id that no uid names (callNeedsOccurrence), and a reply joined to a Stop reply by
// its text (replyTextKey), which an earlier turn's Stop reply can share with an intermediate reply.
// Those are left to ScreenEndpointLine's tail, as before.
type LogRepeats struct {
	filter *repeatFilter
	since  time.Time
}

// NewLogRepeats is a check that has read no log.
func NewLogRepeats() *LogRepeats {
	return &LogRepeats{filter: newRepeatFilter(newMemoryPhaseState())}
}

// NewLogRepeatsSince is a check that has read no log and counts only reports made at or after
// since: Read passes over an earlier one, and one that names no time. A writer that cannot tell
// where every consumer of the log started reading it bounds the check this way, so a report it
// marks repeats one written a short while before, as the tail check's do.
func NewLogRepeatsSince(since time.Time) *LogRepeats {
	return &LogRepeats{filter: newRepeatFilter(newMemoryPhaseState()), since: since}
}

// Read gives the check one line the log holds. Marked lines are read too: as repeatsTail reads them,
// each is another report of its phase.
func (r *LogRepeats) Read(line []byte) {
	event, ok := repeatLine(line)
	if !ok || !r.since.IsZero() && reportTime(event).Before(r.since) {
		return
	}
	r.filter.check(event)
}

// Repeats reports whether event, the next line its writer appends, repeats another capture path's
// report the log holds or an earlier event it was given. event is the event as it is written
// (PrepareEventForWrite), and is counted as written whatever the answer.
func (r *LogRepeats) Repeats(event Event) bool {
	repeat, _ := r.compare(event)
	return repeat
}

// RepeatsExactly is Repeats without the prompts joined by a text and a nearby time (checkPrompt),
// for a caller whose reports are not all of the log's. Where a prompt's own hook report is missing,
// such a join takes another prompt of the same text for it, and a forwarder would send neither
// report of the one.
func (r *LogRepeats) RepeatsExactly(event Event) bool {
	repeat, key := r.compare(event)
	return repeat && !strings.HasPrefix(key, promptMatchPrefix)
}

func (r *LogRepeats) compare(event Event) (repeat bool, key string) {
	key, _, _, repeat = r.filter.check(event)
	return repeat && !callNeedsOccurrence(&event) && !strings.HasPrefix(key, replyTextPrefix), key
}

// repeatsTail reports whether event repeats another capture path's report in the log's tail: what
// a repeatFilter given each earlier line of event's partition (repeatScope), in order, says of it.
// A line can only share the partition when it holds its prompt, request or call id, so lines without
// the id's bytes are skipped undecoded, as dedupeSessionNeedle and mayDuplicate skip them.
func repeatsTail(tail []byte, event Event) bool {
	scope, _ := repeatScope(event)
	id := scope
	if _, after, kinded := strings.Cut(scope, "\x00"); kinded {
		id = after
	}
	needle := dedupeSessionNeedle(id)
	filter := newRepeatFilter(newMemoryPhaseState())
	for _, line := range bytes.Split(tail, []byte{'\n'}) {
		if len(line) == 0 || needle != nil && !bytes.Contains(line, needle) &&
			!bytes.Contains(line, []byte(`\u`)) && !bytes.Contains(line, []byte(`\/`)) {
			continue
		}
		var earlier Event
		if json.Unmarshal(line, &earlier) != nil {
			continue
		}
		if s, ok := repeatScope(earlier); ok && s == scope {
			filter.check(earlier)
		}
	}
	_, _, _, repeat := filter.check(event)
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
	rest, value, idAt, idLast, hasID := withoutMember(block, "id")
	var id string
	if hasID && json.Unmarshal(value, &id) != nil {
		return nil, false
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

// UnmarkRepeat is line, one its writer marked event.repeat, as the writer would have written it
// unmarked: event.repeat taken out, and an event.id derived from the line's content derived again
// without it and put back where it was, as markRepeat derives it with the mark. false when line
// carries no mark. A reader that sends a line without the report it repeats -- Beacon Cloud's
// connect backfill, which stages session-store history without the live reports before it --
// unmarks it, so the forwarder does not drop the only copy it sends.
func UnmarkRepeat(line []byte) ([]byte, bool) {
	body := bytes.TrimRight(line, "\n")
	_, start, end, ok := objectMember(body, "event")
	if !ok || body[start] != '{' {
		return nil, false
	}
	block := body[start:end]
	unmarked, value, _, _, marked := withoutMember(block, "repeat")
	if !marked || string(value) != "true" {
		return nil, false
	}
	splice := func(block []byte) []byte {
		out := append([]byte(nil), body[:start]...)
		out = append(out, block...)
		return append(out, body[end:]...)
	}
	out := splice(unmarked)
	if rest, value, idAt, idLast, hasID := withoutMember(unmarked, "id"); hasID {
		var id string
		if json.Unmarshal(value, &id) != nil {
			return nil, false
		}
		if markedRest, _, _, _, _ := withoutMember(block, "id"); EventIDForLine(splice(markedRest)) == id {
			id = EventIDForLine(splice(rest))
		}
		quoted, err := json.Marshal(id)
		if err != nil {
			return nil, false
		}
		member := append(append([]byte(`"id":`), quoted...), ',')
		if idLast {
			member = append([]byte(`,"id":`), quoted...)
		}
		out = splice(append(append(append([]byte(nil), rest[:idAt]...), member...), rest[idAt:]...))
	}
	return append(out, line[len(body):]...), true
}

// withoutMember is object, a compact JSON object, without its member key: what is left, the
// member's value, where it was in what is left (at the comma before it when it was the last
// member, last), and whether object has it. Without it, rest is object and at is -1.
func withoutMember(object []byte, key string) (rest, value []byte, at int, last, ok bool) {
	keyStart, valueStart, valueEnd, ok := objectMember(object, key)
	if !ok {
		return object, nil, -1, false, false
	}
	cutStart, cutEnd := keyStart, valueEnd
	if object[cutEnd] == ',' {
		cutEnd++
	} else if object[cutStart-1] == ',' {
		cutStart--
		last = true
	}
	return append(append([]byte(nil), object[:cutStart]...), object[cutEnd:]...), object[valueStart:valueEnd], cutStart, last, true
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
