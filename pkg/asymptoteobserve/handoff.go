package asymptoteobserve

import (
	"fmt"
	"regexp"
	"strings"
	"sync"
)

// HandoffInfo links a session to the session it was handed off from: the one whose brief
// `beacon handoff resume` pointed it at.
type HandoffInfo struct {
	SourceHarness   string `json:"source_harness,omitempty"`
	SourceSessionID string `json:"source_session_id,omitempty"`
}

// The handoff marker is the one line `beacon handoff resume` adds to a new session's first prompt so
// that whatever records the prompt can link the new session to the old one. It is a claim made in
// prompt text, not a verified identity: anyone can type it, and a session.handoff event records that
// the marker was observed, nothing more. A harness name may carry a hyphen, as devin-cli does.
//
// The patterns compile on first use: counted repetition compiles to one instruction per count, and
// a hook process that never meets a marker should not pay for building them.
var (
	handoffMarkerPattern = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`\[beacon-handoff from=([a-z0-9_-]{1,64}) session=([A-Za-z0-9._:\-]{1,200})\]`)
	})
	handoffHarnessChars = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`^[a-z0-9_-]{1,64}$`) })
	handoffSessionChars = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`^[A-Za-z0-9._:\-]{1,200}$`) })
)

// HandoffMarker returns the marker naming harness's session sessionID, or "" when either value
// cannot be carried in one (an id with spaces, for instance), so a caller never writes a marker
// that parses back differently.
func HandoffMarker(harness, sessionID string) string {
	harness = NormalizeHarnessName(harness)
	if !handoffHarnessChars().MatchString(harness) || !handoffSessionChars().MatchString(sessionID) {
		return ""
	}
	return fmt.Sprintf("[beacon-handoff from=%s session=%s]", harness, sessionID)
}

// ParseHandoffMarker finds the first handoff marker in text.
func ParseHandoffMarker(text string) (HandoffInfo, bool) {
	if !strings.Contains(text, handoffMarkerPrefix) {
		return HandoffInfo{}, false
	}
	match := handoffMarkerPattern().FindStringSubmatch(text)
	if match == nil {
		return HandoffInfo{}, false
	}
	return HandoffInfo{SourceHarness: NormalizeHarnessName(match[1]), SourceSessionID: match[2]}, true
}

// HandoffLink is the session.handoff event a prompt whose text carries the handoff marker reports
// beside itself, false when text carries none: what every session collector writes after such a
// prompt, from the prompt's own event, so the link has the prompt's session, harness, time and
// provenance and nothing the prompt said. Its id and action are the writer's to derive, as for any
// new event.
func HandoffLink(prompt Event, text string) (Event, bool) {
	info, ok := ParseHandoffMarker(text)
	if !ok {
		return Event{}, false
	}
	link := CloneEvent(prompt)
	link.Event.ID, link.Event.Action, link.Event.Category = "", "session.handoff", InferEventCategory("session.handoff")
	link.Event.Fidelity = FidelityObserved
	link.Severity = SeverityInfo
	link.Message = "Session continued from a " + info.SourceHarness + " session"
	link.Action, link.Prompt, link.Content, link.Raw = nil, nil, nil, nil
	if link.GenAI != nil {
		link.GenAI.Input, link.GenAI.Output, link.GenAI.Usage, link.GenAI.Tool = nil, nil, nil, nil
		link.GenAI.SystemInstructions = nil
		if *link.GenAI == (GenAIInfo{}) {
			link.GenAI = nil
		}
	}
	link.Handoff = &info
	return link, true
}

// handoffMarkerPrefix opens every handoff marker; text without it holds none.
const handoffMarkerPrefix = "[beacon-handoff "

// handoffMarker is the first handoff marker in text, or "".
func handoffMarker(text string) string {
	if !strings.Contains(text, handoffMarkerPrefix) {
		return ""
	}
	return handoffMarkerPattern().FindString(text)
}
