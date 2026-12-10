package cursorsession

import "encoding/json"

// ReadAgentTranscript parses one agent transcript file into records, for a runtime other than
// Cursor that runs Cursor's agent engine and writes its transcripts in the same format. Grok Build
// 2.x is one: it keeps them under ~/.grok/agent-host/projects/*/agent-transcripts. Records without
// a timestamp of their own carry fallbackMS.
func ReadAgentTranscript(path string, fallbackMS int64) ([]Record, error) {
	return (&Store{}).readTranscript(TraceRef{Kind: SourceTranscript, SourcePath: path, UpdatedAtUnixMS: fallbackMS})
}

// nestedTranscriptMessage is the message of a transcript line that keeps its content one level
// down, beside its role: {"role":"user","message":{"content":[...]}}, the shape Cursor's agent
// engine writes. It is nil for a line with any content of its own, so every line that yielded
// records before this shape was read still yields exactly the same ones; only lines that used to
// yield nothing are affected.
func nestedTranscriptMessage(msg map[string]interface{}) map[string]interface{} {
	inner := asMap(msg["message"])
	if inner == nil {
		return nil
	}
	for _, key := range []string{"text", "content", "thinking", "reasoning", "toolCalls", "tool_calls"} {
		if msg[key] != nil {
			return nil
		}
	}
	return inner
}

// toolUseBlocks are the tool calls a nested message lists among its content blocks
// ({"type":"tool_use","id":…,"name":…,"input":{…}}), in the keys transcriptToolCall reads.
func toolUseBlocks(msg map[string]interface{}) []map[string]interface{} {
	var out []map[string]interface{}
	for _, block := range normalizeBlocks(msg["content"]) {
		if pickString(block, "type") == "tool_use" {
			out = append(out, block)
		}
	}
	return out
}

// toolResultFromText reads the text of a nested "tool" message, which the agent engine writes as a
// JSON document naming the call ({"tool_call_id":…,"tool_name":…,"tool_result":…}), into the keys
// transcriptToolResult reads. Text that is not such a document is the output itself.
func toolResultFromText(text string) map[string]interface{} {
	var payload map[string]interface{}
	if err := json.Unmarshal([]byte(text), &payload); err != nil {
		return map[string]interface{}{"output": text}
	}
	output := stringify(payload["tool_result"])
	if output == "" {
		output = text
	}
	return map[string]interface{}{
		"toolCallId": stringFrom(payload["tool_call_id"]),
		"toolName":   stringFrom(payload["tool_name"]),
		"output":     output,
	}
}
