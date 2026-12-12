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
