package learning

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// MemoryRetrieval says how often agents have read a memory through the memory MCP tools, derived
// from the runtime log when the memory is read. Like MemoryReview it is never stored: the log is
// the record, and counting on read keeps hooks free of any write to the memory store.
type MemoryRetrieval struct {
	// Sessions is the number of sessions in which a memory tool returned the memory. A session that
	// fetched it several times counts once, so the number says how widely it is used, not how
	// chatty one agent was.
	Sessions int `json:"sessions"`
	// LastRetrievedAt is the timestamp of the latest such call as the log recorded it, empty when
	// there is none.
	LastRetrievedAt string `json:"last_retrieved_at,omitempty"`
}

// memoryRetrievalTools are the local MCP server's memory tools (internal/mcpserver). Beacon Cloud
// MCP serves tools of the same names, so a call is counted by what it returned, never by its
// server's name, which each person picks when they configure the server.
var memoryRetrievalTools = map[string]bool{
	"search_memory":      true,
	"get_memory":         true,
	"get_memory_context": true,
}

// CountMemoryRetrievals reads the runtime log through stream and counts the sessions in which a
// memory tool returned any of ids, the IDs of one memory's versions: an edit gives a memory a new
// ID, and a session that read an earlier version still read the lesson.
//
// A call counts only when its recorded result names one of the IDs. The tools' results always
// carry each memory's ID (a search summary, or the memory itself), so this counts what the agent
// was given and not what it asked for: a get_memory for a retired or unknown ID returns an error
// and counts for nothing. A runtime that records no tool result contributes nothing rather than a
// guess. Gateway records are skipped: a gateway sees the same result again in the next request,
// under a session the endpoint may name differently, and would count one read twice.
func CountMemoryRetrievals(ids []string, stream func(func(asymptoteobserve.Event) error) error) (MemoryRetrieval, error) {
	want := make(map[string]bool, len(ids))
	for _, id := range ids {
		if id = strings.TrimSpace(id); id != "" {
			want[id] = true
		}
	}
	var result MemoryRetrieval
	if len(want) == 0 {
		return result, nil
	}
	sessions := map[string]bool{}
	var last time.Time
	lastText := ""
	err := stream(func(event asymptoteobserve.Event) error {
		if !memoryToolResult(event) || !resultNamesMemory(event, want) {
			return nil
		}
		// A session ID is the runtime's own, so it is kept apart per harness.
		key := ""
		if event.Session != nil && strings.TrimSpace(event.Session.ID) != "" {
			key = "session\x00" + event.Harness.Name + "\x00" + strings.TrimSpace(event.Session.ID)
		} else {
			// No session to fold it into: the call stands for itself.
			key = "event\x00" + event.Event.ID
		}
		sessions[key] = true
		if at, err := asymptoteobserve.ParseTimestamp(event.Timestamp); err == nil && at.After(last) {
			last, lastText = at, event.Timestamp
		}
		return nil
	})
	if err != nil {
		return MemoryRetrieval{}, err
	}
	result.Sessions = len(sessions)
	result.LastRetrievedAt = lastText
	return result, nil
}

// memoryToolResult reports whether event records the result of a call to a memory tool. Hook and
// plugin paths record an MCP result as mcp.tool_invoked with the server and tool named; a session
// store read can record it as tool.completed under the runtime's tool name alone.
func memoryToolResult(event asymptoteobserve.Event) bool {
	switch event.Event.Action {
	case asymptoteobserve.ActionMCPToolInvoked, "tool.completed":
	default:
		return false
	}
	if event.Harness.CollectionMethod == asymptoteobserve.CollectionMethodGateway {
		return false
	}
	names := []string{}
	if event.MCP != nil {
		names = append(names, event.MCP.Tool)
	}
	if event.Tool != nil {
		names = append(names, event.Tool.Name)
	}
	if event.GenAI != nil && event.GenAI.Tool != nil {
		names = append(names, event.GenAI.Tool.Name)
	}
	for _, name := range names {
		if isMemoryToolName(name) {
			return true
		}
	}
	return false
}

// isMemoryToolName reports whether name is a memory tool's, bare or behind the server prefix a
// runtime gives it: `mcp__<server>__get_memory` (Claude Code and the runtimes that copied it),
// `mcp_<server>_get_memory` (Gemini CLI, VS Code), `<server>_get_memory` (Junie keeps it in
// mcp.tool), `<server>__get_memory` (OpenClaw), `MCP:get_memory` (Cursor), `<server>.get_memory`
// (Vibe). The prefix cannot be split reliably (a server's name may hold the separator), so the
// tool is matched at the end after a separator. A different server's tool of the same name is
// harmless: a call counts only when its result returns one of the memory's IDs.
func isMemoryToolName(name string) bool {
	name = strings.ToLower(strings.TrimSpace(name))
	for tool := range memoryRetrievalTools {
		if name == tool {
			return true
		}
		if prefix, found := strings.CutSuffix(name, tool); found && prefix != "" {
			switch prefix[len(prefix)-1] {
			case '_', ':', '.':
				return true
			}
		}
	}
	return false
}

// resultNamesMemory reports whether the call's recorded result returned one of want. The result may
// be the tool's JSON object, a CallToolResult, a list of MCP content blocks whose text is that
// JSON, any of those kept as JSON text, or a plain string.
//
// Where the result is the tools' JSON, only what it says it returned counts: the leading ids list,
// else each summary's id (search_memory, get_memory_context), else the top-level id (get_memory).
// A memory's body can name another memory ("replaces memory_..."), and that is not a retrieval of
// the other one. A result with none of that structure, such as one cut short in the log before its
// JSON closes, falls back to finding the ID in its text.
func resultNamesMemory(event asymptoteobserve.Event, want map[string]bool) bool {
	if event.GenAI == nil || event.GenAI.Tool == nil || event.GenAI.Tool.Call == nil || event.GenAI.Tool.Call.Result == nil {
		return false
	}
	// The producer's explicit outcome, as beacon mcp audit reads it.
	if event.MCP != nil && event.MCP.Success != nil && !*event.MCP.Success {
		return false
	}
	result := decodeJSONText(event.GenAI.Tool.Call.Result)
	if object, ok := result.(map[string]interface{}); ok {
		// MCP's structured error flag: the call failed, whatever its text names.
		if isError, _ := object["isError"].(bool); isError {
			return false
		}
	}
	if ids, structured := returnedMemoryIDs(result); structured {
		for _, id := range ids {
			if want[id] {
				return true
			}
		}
		return false
	}
	text := asymptoteobserve.ToolResultPlainText(result)
	for id := range want {
		if containsRetrievedID(text, id) {
			return true
		}
	}
	return false
}

// decodeJSONText reads a string that is JSON as what it encodes. Some runtimes keep a result as the
// JSON text they received (a Codex rollout stores a string), and a content block's text is the
// tool's JSON as text.
func decodeJSONText(value interface{}) interface{} {
	text, ok := value.(string)
	if !ok {
		return value
	}
	trimmed := strings.TrimSpace(text)
	if !strings.HasPrefix(trimmed, "{") && !strings.HasPrefix(trimmed, "[") {
		return value
	}
	var decoded interface{}
	if json.Unmarshal([]byte(trimmed), &decoded) != nil {
		return value
	}
	return decoded
}

// returnedMemoryIDs finds the memory tools' own result object in result, through a CallToolResult's
// content and content blocks' text, and returns the IDs it says it returned. structured is false
// when there is no such object.
func returnedMemoryIDs(result interface{}) (ids []string, structured bool) {
	switch value := result.(type) {
	case []interface{}:
		for _, item := range value {
			found, ok := returnedMemoryIDs(item)
			ids = append(ids, found...)
			structured = structured || ok
		}
		return ids, structured
	case map[string]interface{}:
		if content, ok := value["content"].([]interface{}); ok {
			return returnedMemoryIDs(content)
		}
		if value["type"] == "text" {
			if text, ok := value["text"].(string); ok {
				if decoded := decodeJSONText(text); !isString(decoded) {
					return returnedMemoryIDs(decoded)
				}
			}
			return nil, false
		}
		if list, ok := value["ids"].([]interface{}); ok {
			return stringsOf(list), true
		}
		for _, key := range []string{"memories", "context"} {
			if list, ok := value[key].([]interface{}); ok {
				for _, item := range list {
					if summary, ok := item.(map[string]interface{}); ok {
						if id, ok := summary["id"].(string); ok {
							ids = append(ids, id)
						}
					}
				}
				return ids, true
			}
		}
		if id, ok := value["id"].(string); ok {
			return []string{id}, true
		}
	}
	return nil, false
}

func isString(value interface{}) bool {
	_, ok := value.(string)
	return ok
}

func stringsOf(list []interface{}) []string {
	out := make([]string, 0, len(list))
	for _, item := range list {
		if text, ok := item.(string); ok {
			out = append(out, text)
		}
	}
	return out
}

// memoryNotFound is how the memory tools' error names an ID they could not return (an earlier
// version, a retired memory, another project's); a runtime may keep it as plain text, wrapped in
// its own message, rather than flag the call as failed.
const memoryNotFound = "memory not found: "

// containsRetrievedID reports whether id occurs in text as a whole ID, with no ID character on
// either side (memory_ab is not found inside memory_abc), and not as the subject of the memory
// tools' not-found error.
func containsRetrievedID(text, id string) bool {
	for start := 0; ; {
		i := strings.Index(text[start:], id)
		if i < 0 {
			return false
		}
		i += start
		end := i + len(id)
		if (i == 0 || !idByte(text[i-1])) && (end == len(text) || !idByte(text[end])) && !strings.HasSuffix(text[:i], memoryNotFound) {
			return true
		}
		start = i + 1
	}
}

func idByte(b byte) bool {
	return b == '_' || b == '-' || '0' <= b && b <= '9' || 'a' <= b && b <= 'z' || 'A' <= b && b <= 'Z'
}
