package dashboard

import (
	"strings"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// SessionConversation is what the session page shows for an app whose sessions are conversations
// (a chat app) or questions about a meeting: the session's trace summary and its messages as
// asymptoteobserve.TraceMessages derives them, the same derivation beacon.sh's shared trace page
// renders. Account and Machine name who held the conversation and where, from its first event.
type SessionConversation struct {
	Trace    asymptoteobserve.TraceSummaryV1   `json:"trace"`
	Messages []asymptoteobserve.TraceMessageV1 `json:"messages"`
	Account  string                            `json:"account,omitempty"`
	Machine  string                            `json:"machine,omitempty"`
}

// BuildSessionConversation derives the conversation of the events the session page lists for
// session. ok is false when no event has that session ID.
func BuildSessionConversation(logPath, session string) (SessionConversation, bool, error) {
	show, records, ok, err := sessionShow(logPath, session)
	if err != nil || !ok {
		return SessionConversation{}, ok, err
	}
	bundle := TraceBundleFromShow(show, "")
	out := SessionConversation{
		Trace:    show.Trace,
		Messages: asymptoteobserve.TraceMessages(bundle),
	}
	first := records[0].Event
	out.Account = conversationAccount(first.User.Name, first.User.UID)
	out.Machine = strings.TrimSpace(first.Endpoint.Hostname)
	return out, true, nil
}

// conversationAccount names an account as "name (uid)", or whichever of the two is known.
func conversationAccount(name, uid string) string {
	name, uid = strings.TrimSpace(name), strings.TrimSpace(uid)
	switch {
	case name != "" && uid != "" && name != uid:
		return name + " (" + uid + ")"
	case name != "":
		return name
	}
	return uid
}

// attachDialogue reuses the trace projection's redaction, cross-capture prompt
// matching and reply selection. Only project speech here. The session has already
// read and paired its action phases, and the inspector needs those original rows.
func attachDialogue(records []EventRecord, events []SessionEventRecord) {
	var bundle asymptoteobserve.TraceBundleV1
	index := make(map[string]int)
	for i, row := range events {
		if row.Internal || (row.Kind != asymptoteobserve.EventKindUserMessage && row.Kind != asymptoteobserve.EventKindAgentMessage) {
			continue
		}
		event := traceEventFromRecord(records[i], i+1)
		if _, seen := index[event.ID]; seen {
			continue
		}
		index[event.ID] = i
		bundle.Events = append(bundle.Events, event)
		events[i].DialogueTruncated = event.Content != nil && event.Content.Truncated
	}
	for _, message := range asymptoteobserve.TraceMessages(bundle) {
		if i, ok := index[message.ID]; ok && (message.Kind == asymptoteobserve.TraceMessageKindPrompt || message.Kind == asymptoteobserve.TraceMessageKindAssistant) {
			events[i].Dialogue = message.Text
		}
	}
}
