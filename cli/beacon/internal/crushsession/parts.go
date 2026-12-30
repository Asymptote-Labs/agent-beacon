package crushsession

import (
	"encoding/json"
	"fmt"
)

// PartKind is a part kind Crush writes (partType in internal/message/message.go) that Beacon maps.
type PartKind string

const (
	PartText       PartKind = "text"
	PartReasoning  PartKind = "reasoning"
	PartToolCall   PartKind = "tool_call"
	PartToolResult PartKind = "tool_result"
)

// Part is one decoded part. Only the field for its Kind is set.
type Part struct {
	Kind      PartKind
	Text      TextPart
	Reasoning ReasoningPart
	Call      ToolCallPart
	Result    ToolResultPart
}

// MessageParts is a message's parts column decoded, in the order Crush stored them. Crush stores
// the parts as a JSON array of {"type": ..., "data": ...} (marshalParts).
type MessageParts struct {
	Parts []Part
	// Ignored counts parts of a kind Beacon does not map: finish markers, images and binary
	// attachments, and any kind a later Crush adds.
	Ignored int
}

// TextPart is a "text" part.
type TextPart struct {
	Text string `json:"text"`
	// Hidden text is never shown to the person (Crush uses it for injected instructions).
	Hidden bool `json:"hidden,omitempty"`
}

// ReasoningPart is a "reasoning" part. Signatures and provider metadata are not read.
type ReasoningPart struct {
	Thinking string `json:"thinking"`
}

// ToolCallPart is a "tool_call" part. Input is the arguments as the model sent them, a JSON text.
type ToolCallPart struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Input string `json:"input"`
	// Finished says the model finished sending the call. A call left unfinished (the turn was
	// cancelled while it streamed) was never run.
	Finished bool `json:"finished"`
}

// ToolResultPart is a "tool_result" part.
type ToolResultPart struct {
	ToolCallID string `json:"tool_call_id"`
	Name       string `json:"name"`
	Content    string `json:"content"`
	IsError    bool   `json:"is_error"`
}

type storedPart struct {
	Type string          `json:"type"`
	Data json.RawMessage `json:"data"`
}

// decodeParts decodes a parts column. A column that is not a JSON array is an error, since the
// message cannot be mapped at all; a single part whose data does not decode is skipped and
// counted, so one odd part does not cost the rest of the message.
func decodeParts(column string) (MessageParts, int, error) {
	var stored []storedPart
	if err := json.Unmarshal([]byte(column), &stored); err != nil {
		return MessageParts{}, 0, fmt.Errorf("decode message parts: %w", err)
	}
	var parts MessageParts
	malformed := 0
	for _, raw := range stored {
		part := Part{Kind: PartKind(raw.Type)}
		var err error
		switch part.Kind {
		case PartText:
			err = json.Unmarshal(raw.Data, &part.Text)
		case PartReasoning:
			err = json.Unmarshal(raw.Data, &part.Reasoning)
		case PartToolCall:
			err = json.Unmarshal(raw.Data, &part.Call)
		case PartToolResult:
			err = json.Unmarshal(raw.Data, &part.Result)
		default:
			parts.Ignored++
			continue
		}
		if err != nil {
			malformed++
			continue
		}
		parts.Parts = append(parts.Parts, part)
	}
	return parts, malformed, nil
}

// visibleText joins the text the person sees: the text parts that are not hidden.
func (p MessageParts) visibleText() string {
	var visible []string
	for _, part := range p.Parts {
		if part.Kind == PartText && !part.Text.Hidden && part.Text.Text != "" {
			visible = append(visible, part.Text.Text)
		}
	}
	return joinNonBlank(visible)
}
