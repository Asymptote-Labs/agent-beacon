package policyevent

import (
	"strings"

	obs "github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// SessionModels reads the events of a stream, in the order they happened, with the model an
// enforcement request for each of them names. The enforcement hooks keep a session's model: from
// its start, changed when a prompt names another model (Codex and Cursor name it on every prompt)
// or the developer switches model, and every prompt and tool call they send carries it. A record
// carries only what its own hook input named, and Claude Code names the model at SessionStart
// alone, so its prompts and tool calls are recorded with none. Without this a rule on e.model
// decides a session's history differently from how it decided the session live.
//
// A record of a model switch would set the model in force too; no hook records one yet, so a
// session's history reads with the model it last started or prompted with.
//
// The zero value is ready to use. It keeps one model per session it has read.
type SessionModels struct {
	inForce map[sessionKey]string
}

type sessionKey struct{ harness, session string }

// Read returns e as an enforcement request for it would read: a prompt or tool call that names no
// model reads with its session's model in force. A session's start or a prompt that names a model
// sets the model in force for the session's later events; a tool call's own model, such as a
// request a runtime makes on a smaller model in the background, never does. Any other event is
// returned as it is, a network connection among them: whoever decides on one is told no model.
func (s *SessionModels) Read(e obs.Event) obs.Event {
	if e.Session == nil || strings.TrimSpace(e.Session.ID) == "" {
		return e
	}
	kind := KindOf(e)
	if kind == "" || kind == KindNetwork {
		return e
	}
	key := sessionKey{harness: e.Harness.Name, session: e.Session.ID}
	if strings.TrimSpace(e.Model) == "" {
		if kind != KindSession {
			e.Model = s.inForce[key]
		}
		return e
	}
	if kind == KindSession || kind == KindPrompt {
		if s.inForce == nil {
			s.inForce = map[sessionKey]string{}
		}
		s.inForce[key] = e.Model
	}
	return e
}
