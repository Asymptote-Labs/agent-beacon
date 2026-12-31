package crushsession

import (
	"encoding/json"
	"strings"
)

// MessagePart is one element of Crush's messages.parts JSON array: {"type": "...", "data": {...}}.
type MessagePart struct {
	Type string          `json:"type"`
	Data json.RawMessage `json:"data"`
}

type textPartData struct {
	Text string `json:"text"`
}

type reasoningPartData struct {
	Thinking string `json:"thinking"`
	Text     string `json:"text"`
}

type toolCallPartData struct {
	ID               string          `json:"id"`
	Name             string          `json:"name"`
	Input            json.RawMessage `json:"input"`
	ProviderExecuted bool            `json:"provider_executed"`
	Finished         bool            `json:"finished"`
	StartedAtMS      int64           `json:"started_at_ms"`
}

type toolResultPartData struct {
	ToolCallID   string          `json:"tool_call_id"`
	Name         string          `json:"name"`
	Content      string          `json:"content"`
	Metadata     json.RawMessage `json:"metadata"`
	IsError      bool            `json:"is_error"`
	FinishedAtMS int64           `json:"finished_at_ms"`
}

type finishPartData struct {
	Reason  string `json:"reason"`
	Time    int64  `json:"time"`
	Message string `json:"message"`
	Details string `json:"details"`
}

type shellCommandPartData struct {
	Command  string `json:"command"`
	Output   string `json:"output"`
	ExitCode *int   `json:"exit_code"`
}

func decodeParts(raw string) ([]MessagePart, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "null" {
		return nil, false
	}
	var parts []MessagePart
	if err := json.Unmarshal([]byte(raw), &parts); err != nil {
		return nil, true
	}
	return parts, false
}

// decodeToolInput decodes Crush's tool_call.input, which is stored as either a JSON string
// containing an object (Crush's sqlc serialization) or a raw JSON object.
func decodeToolInput(raw json.RawMessage) map[string]any {
	if len(raw) == 0 {
		return nil
	}
	var asObj map[string]any
	if err := json.Unmarshal(raw, &asObj); err == nil && asObj != nil {
		return asObj
	}
	var asStr string
	if err := json.Unmarshal(raw, &asStr); err == nil && strings.TrimSpace(asStr) != "" {
		if err := json.Unmarshal([]byte(asStr), &asObj); err == nil && asObj != nil {
			return asObj
		}
	}
	return nil
}

func stringField(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
				return s
			}
		}
	}
	return ""
}
