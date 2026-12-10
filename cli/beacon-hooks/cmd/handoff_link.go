package cmd

import (
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// handoffLinkEvent is the session.handoff event a prompt implies when it carries the marker
// `beacon handoff resume` puts in a new session's first prompt. event is the prompt event; the
// link keeps the session, workspace and harness from it and drops the prompt text, which the
// prompt event already records.
//
// The event is observed: the marker was in the prompt. It is not verified, since anyone can type
// the marker; it records the claim.
func handoffLinkEvent(event *asymptoteobserve.Event, prompt string) (normalizedEvent, bool) {
	info, ok := asymptoteobserve.ParseHandoffMarker(prompt)
	if !ok {
		return normalizedEvent{}, false
	}
	linked := &asymptoteobserve.Event{}
	if event != nil {
		linked = new(asymptoteobserve.CloneEvent(*event))
	}
	linked.Prompt, linked.GenAI, linked.Content = nil, nil, nil
	linked.Handoff = &asymptoteobserve.HandoffInfo{SourceHarness: info.SourceHarness, SourceSessionID: info.SourceSessionID}
	return normalizedEvent{
		action:   "session.handoff",
		severity: "info",
		message:  "Session continued from a " + info.SourceHarness + " session",
		event:    linked,
	}, true
}
