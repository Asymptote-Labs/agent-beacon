package asymptoteobserve

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
)

// eventFacts are the fields of an endpoint event that say which action it describes and which
// report of that action it is. It is the one view both identities are computed from: the event.id
// a writer stamps (EventIDForLine over a serialized line, EventID over the struct) and the
// duplicate suppression every writer applies (IsDuplicateEndpointEvent). They used to read these
// fields through two hand-kept copies, one over a decoded map and one over the struct, so every
// action they identify had to be taught to both.
//
// A line is decoded straight into it (decodeEventFacts); an Event is copied into it
// (factsFromEvent). Every value is held as the serialized line presents it: trimmed, invalid UTF-8
// as U+FFFD, and a non-string scalar in its JSON spelling.
type eventFacts struct {
	Timestamp  looseString `json:"timestamp"`
	Repository looseString `json:"repository"`
	Message    looseString `json:"message"`
	Model      looseString `json:"model"`
	Event      struct {
		Action looseString `json:"action"`
	} `json:"event"`
	Session struct {
		ID               looseString `json:"id"`
		WorkingDirectory looseString `json:"working_directory"`
	} `json:"session"`
	Harness struct {
		Name             looseString `json:"name"`
		CollectionMethod looseString `json:"collection_method"`
	} `json:"harness"`
	GenAI struct {
		Tool struct {
			Call struct {
				ID looseString `json:"id"`
			} `json:"call"`
		} `json:"tool"`
	} `json:"gen_ai"`
	Prompt struct {
		ID   looseString `json:"id"`
		Text looseString `json:"text"`
	} `json:"prompt"`
	MCP struct {
		Server looseString `json:"server"`
		Tool   looseString `json:"tool"`
	} `json:"mcp"`
	Tool struct {
		Name     looseString `json:"name"`
		Path     looseString `json:"path"`
		Command  looseString `json:"command"`
		Argument looseString `json:"argument"`
	} `json:"tool"`
	Command struct {
		Command looseString `json:"command"`
	} `json:"command"`
	File struct {
		Path looseString `json:"path"`
	} `json:"file"`
	Content struct {
		Hash looseString `json:"hash"`
	} `json:"content"`
}

// decodeEventFacts reads the facts from one serialized event. ok is false only for a line that is
// not JSON. A value of the wrong shape -- an object where a string belongs, a string where an
// object does -- leaves that fact empty and the rest decoded, as reading the line generically and
// walking it would.
func decodeEventFacts(line []byte) (eventFacts, bool) {
	var f eventFacts
	if err := json.Unmarshal(line, &f); err != nil {
		var typeErr *json.UnmarshalTypeError
		if !errors.As(err, &typeErr) {
			return eventFacts{}, false
		}
	}
	return f, true
}

// factsFromEvent is the facts of event as decodeEventFacts would read them from its serialized
// line, without serializing it.
func factsFromEvent(event *Event) eventFacts {
	s := func(v string) looseString { return looseString(jsonFieldString(v)) }
	var f eventFacts
	f.Timestamp, f.Repository, f.Message, f.Model = s(event.Timestamp), s(event.Repository), s(event.Message), s(event.Model)
	f.Event.Action = s(event.Event.Action)
	f.Harness.Name, f.Harness.CollectionMethod = s(event.Harness.Name), s(event.Harness.CollectionMethod)
	if event.Session != nil {
		f.Session.ID, f.Session.WorkingDirectory = s(event.Session.ID), s(event.Session.WorkingDirectory)
	}
	if g := event.GenAI; g != nil && g.Tool != nil && g.Tool.Call != nil {
		f.GenAI.Tool.Call.ID = s(g.Tool.Call.ID)
	}
	if event.Prompt != nil {
		f.Prompt.ID, f.Prompt.Text = s(event.Prompt.ID), s(event.Prompt.Text)
	}
	if event.MCP != nil {
		f.MCP.Server, f.MCP.Tool = s(event.MCP.Server), s(event.MCP.Tool)
	}
	if event.Tool != nil {
		f.Tool.Name, f.Tool.Path, f.Tool.Command = s(event.Tool.Name), s(event.Tool.Path), s(event.Tool.Command)
		f.Tool.Argument = s(event.Tool.Argument)
	}
	if event.Command != nil {
		f.Command.Command = s(event.Command.Command)
	}
	if event.File != nil {
		f.File.Path = s(event.File.Path)
	}
	if event.Content != nil {
		f.Content.Hash = s(event.Content.Hash)
	}
	return f
}

// action is the event's action folded to lower case, the form every comparison uses.
func (f eventFacts) action() string {
	return strings.ToLower(string(f.Event.Action))
}

// target names what an event of an identifiable action acted on, folded so the capture paths'
// different spellings of one target agree, and keyed to the argument it was read from when the
// event names one (withArgument); "" for any other action, or when nothing names it.
func (f eventFacts) target() string {
	return withArgument(f.actionTarget(), string(f.Tool.Argument))
}

func (f eventFacts) actionTarget() string {
	switch f.action() {
	case "mcp.tool_invoked":
		return canonicalTarget("mcp", string(f.MCP.Server), firstNonEmptyString(string(f.MCP.Tool), string(f.Tool.Name), string(f.Message)))
	case "command.executed":
		return canonicalLiteralTarget("command", string(f.Command.Command), string(f.Tool.Command))
	case "file.read", "file.modified":
		// The path alone, deliberately. file.operation is the one part of a file
		// event the two capture paths describe differently for the same action:
		// a Claude Code Write reaches the hook through diffFields, which records
		// "modify", and reaches the collector as "create". Including it in the
		// target let one action fail to match itself, so every Write stayed in
		// the log twice however well the two events were identified otherwise.
		//
		// Nothing is lost by dropping it. The action already separates a read
		// from a write, and within file.modified the operation only ever varies
		// between two words for the same event -- so it discriminated nothing
		// and disagreed often.
		return canonicalLiteralTarget("file", string(f.File.Path))
	case "tool.completed":
		return canonicalTarget("tool.completed", string(f.Model), string(f.Message))
	case "tool.invoked", "tool.failed":
		return canonicalTarget("tool", string(f.Tool.Name), string(f.Tool.Path), string(f.Message))
	default:
		return ""
	}
}

// callIdentity names the one tool call an event reports, when the runtime named it: its session,
// action, target and the runtime's call ID. Timestamps, content and the working directory are
// deliberately left out, so every report of one call -- the hook's, the OTLP export's, a session
// sync's -- names it the same way even though they are written seconds apart with different
// fields (Claude Code's export carries no working directory at all). "" when the event names no
// call.
func (f eventFacts) callIdentity() string {
	callID := string(f.GenAI.Tool.Call.ID)
	if callID == "" {
		return ""
	}
	target := f.target()
	if target == "" {
		return ""
	}
	return string(f.Session.ID) + "\x00" + f.action() + "\x00" + target + "\x00" + callID
}

// promptReport is the event as one report of a user prompt.
func (f eventFacts) promptReport() PromptReport {
	report := PromptReport{ID: string(f.Prompt.ID), Text: string(f.Prompt.Text), TextHash: string(f.Content.Hash)}
	if ts, err := ParseTimestamp(string(f.Timestamp)); err == nil {
		report.Time = ts
	}
	return report
}

// looseString is a JSON value read as text the way a generic reader of the line would: a string
// trimmed, null empty, and any other value in its JSON spelling (a numeric session id is "42").
type looseString string

func (s *looseString) UnmarshalJSON(data []byte) error {
	if len(data) > 0 && data[0] == '"' {
		var text string
		if err := json.Unmarshal(data, &text); err != nil {
			return err
		}
		*s = looseString(strings.TrimSpace(text))
		return nil
	}
	if bytes.Equal(data, []byte("null")) {
		*s = ""
		return nil
	}
	var value interface{}
	if err := json.Unmarshal(data, &value); err != nil {
		return err
	}
	*s = looseString(stringValue(value))
	return nil
}
