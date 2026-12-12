package harness2session

import (
	"strconv"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/jsonmap"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/toolclass"
)

// mapCodexExec maps Codex's `exec --json` stream (codex-rs/exec/src/exec_events.rs): thread.started
// names the thread, turn.completed carries usage, and each thread item is reported as it starts,
// updates and completes. Only item.completed is mapped, since that is the item's final state; an
// item still in progress when the stream ended -- a command the timeout killed -- has no outcome to
// record. Harness² gives the prompt as an argument, so it is not in the stream.
func (m *mapper) mapCodexExec(lines []Line) {
	// turn.completed reports the thread's running total (usage_from_last_total in
	// event_processor_with_jsonl_output.rs), so each turn's own usage is the difference from the
	// previous turn's. The previous total is tracked over every line, written or not, so a sweep
	// that resumes mid-stream differences against the right base.
	var previous asymptoteobserve.CodexTokenUsage
	for _, line := range lines {
		switch str(line.Object, "type") {
		case "thread.started":
			m.emitStarted(line, 0, schema.FidelityObserved)
		case "turn.completed":
			total := codexUsageOf(object(line.Object, "usage"))
			if m.emits(line) {
				m.emitUsage(line, 0, asymptoteobserve.CodexUsage(asymptoteobserve.CodexUsageDelta(total, previous)))
			}
			previous = total
		case "turn.failed":
			if m.emits(line) {
				m.emitError(line, 0, schema.SeverityHigh, "turn_failed", str(object(line.Object, "error"), "message"))
			}
		case "error":
			if m.emits(line) {
				m.emitError(line, 0, schema.SeverityHigh, "stream_error", str(line.Object, "message"))
			}
		case "item.completed":
			if m.emits(line) {
				m.emitCodexItem(line, object(line.Object, "item"))
			}
		}
	}
}

func (m *mapper) emitCodexItem(line Line, item map[string]interface{}) {
	id := str(item, "id")
	switch str(item, "type") {
	case "agent_message":
		m.emitText(line, 0, "agent.message", "assistant", str(item, "text"))
	case "reasoning":
		m.emitText(line, 0, "agent.reasoning", "reasoning", str(item, "text"))
	case "command_execution":
		m.emitCodexCommand(line, id, item)
	case "file_change":
		m.emitCodexFileChange(line, id, item)
	case "mcp_tool_call":
		m.emitCodexMCP(line, id, item)
	case "web_search":
		ev := m.base(line, 0, "tool.completed", schema.SeverityInfo, schema.FidelityObserved, "Harness² executor web search")
		ev.Tool = &schema.ToolInfo{Name: "web_search"}
		toolCall(&ev, "web_search", id, map[string]interface{}{"query": str(item, "query")}, nil)
		m.append(line, "tool."+id, ev)
	case "collab_tool_call":
		m.emitCodexCollab(line, id, item)
	case "error":
		// A thread item error is a warning Codex surfaced and carried on past; turn.failed and the
		// top-level error event are the ones that end a turn.
		m.emitError(line, 0, schema.SeverityMedium, "item_error", str(item, "message"))
	}
}

// emitCodexCommand records a command item. A command Codex reports failed (a non-zero exit) or
// declined is tool.failed, as every failed call is; it keeps its command block and exit code.
func (m *mapper) emitCodexCommand(line Line, id string, item map[string]interface{}) {
	status := str(item, "status")
	command := str(item, "command")
	class := toolclass.Harness2Codex.Classify(toolclass.Call{Name: "command_execution", Failed: status == "failed" || status == "declined"})
	message := class.Message
	if status == "declined" {
		// A declined command was already tool.failed, under this message; its event keeps both.
		message = "Harness² executor command declined"
	}
	ev := m.base(line, 0, class.Action, class.Severity, schema.FidelityObserved, message)
	ev.Tool = &schema.ToolInfo{Name: "shell", Command: command}
	output := str(item, "aggregated_output")
	info := &schema.CommandInfo{Command: command, Output: output}
	info.ExitCode = exitCode(item, "exit_code")
	ev.Command = info
	var result interface{}
	if output != "" {
		result = output
		ev.Content = asymptoteobserve.ContentMarker(output)
	}
	toolCall(&ev, "shell", id, map[string]interface{}{"command": command}, result)
	if status == "failed" || status == "declined" {
		ev.Error = &schema.ErrorInfo{Type: "command_" + status}
	}
	m.append(line, "tool."+id, ev)
}

// emitCodexFileChange writes one file event per path an apply_patch touched. The stream reports the
// paths and what happened to each, not the patch itself, so these events carry no diff.
func (m *mapper) emitCodexFileChange(line Line, id string, item map[string]interface{}) {
	changes, _ := item["changes"].([]interface{})
	failed := str(item, "status") == "failed"
	for i, raw := range changes {
		change, _ := raw.(map[string]interface{})
		path := str(change, "path")
		if path == "" {
			continue
		}
		class := toolclass.Harness2Codex.Classify(toolclass.Call{Name: "file_change", Failed: failed, Args: map[string]any{"kind": str(change, "kind")}})
		message := class.Message
		if !failed {
			// The message this collector always wrote for a change that landed.
			message = "Harness² executor file " + class.Kind.FileOperation()
		}
		ev := m.base(line, 0, class.Action, class.Severity, schema.FidelityObserved, message)
		ev.Tool = &schema.ToolInfo{Name: "apply_patch", Path: path}
		ev.File = &schema.FileInfo{Path: path, Operation: class.Kind.FileOperation(), Language: jsonmap.Language(path)}
		toolCall(&ev, "apply_patch", id, map[string]interface{}{"path": path, "kind": str(change, "kind")}, nil)
		if failed {
			ev.Error = &schema.ErrorInfo{Type: "patch_failed"}
		}
		m.append(line, "file."+id+"."+strconv.Itoa(i), ev)
	}
}

// emitCodexMCP records an MCP item, which states its server and tool apart.
func (m *mapper) emitCodexMCP(line Line, id string, item map[string]interface{}) {
	server, tool := str(item, "server"), str(item, "tool")
	errObj := object(item, "error")
	class := toolclass.Harness2Codex.Classify(toolclass.Call{Name: "mcp_tool_call", Failed: errObj != nil || str(item, "status") == "failed"})
	ev := m.base(line, 0, class.Action, class.Severity, schema.FidelityObserved, class.Message)
	ev.Tool = &schema.ToolInfo{Name: asymptoteobserve.FirstNonEmpty(tool, "unknown")}
	ev.MCP = &schema.MCPInfo{Server: server, Tool: tool}
	var result interface{}
	if value, ok := item["result"]; ok && value != nil {
		result = value
	}
	toolCall(&ev, ev.Tool.Name, id, item["arguments"], result)
	if class.Failed {
		ev.Error = &schema.ErrorInfo{Type: "tool_error"}
		if text := str(errObj, "message"); text != "" {
			ev.Raw["error_message"] = text
		}
	}
	m.append(line, "tool."+id, ev)
}

// emitCodexCollab records a call to one of Codex's agent-collaboration tools (spawn_agent,
// send_input, wait, close_agent). The agents it reaches run as their own threads, which this stream
// does not contain, so the call is recorded as a tool call with the thread ids it names.
func (m *mapper) emitCodexCollab(line Line, id string, item map[string]interface{}) {
	tool := asymptoteobserve.FirstNonEmpty(str(item, "tool"), "collab")
	action, severity := "tool.completed", schema.SeverityInfo
	if str(item, "status") == "failed" {
		action, severity = "tool.failed", schema.SeverityHigh
	}
	ev := m.base(line, 0, action, severity, schema.FidelityObserved, "Harness² executor agent collaboration")
	ev.Tool = &schema.ToolInfo{Name: tool}
	args := map[string]interface{}{}
	for _, key := range []string{"sender_thread_id", "receiver_thread_ids", "prompt"} {
		if value, ok := item[key]; ok && value != nil {
			args[key] = value
		}
	}
	toolCall(&ev, tool, id, args, item["agents_states"])
	m.append(line, "tool."+id, ev)
}

// codexUsageOf decodes a turn.completed usage object; the conversion is CodexUsage's.
func codexUsageOf(m map[string]interface{}) asymptoteobserve.CodexTokenUsage {
	return asymptoteobserve.CodexTokenUsage{
		InputTokens:           positive(m, "input_tokens"),
		CachedInputTokens:     positive(m, "cached_input_tokens"),
		CacheWriteInputTokens: positive(m, "cache_write_input_tokens"),
		OutputTokens:          positive(m, "output_tokens"),
		ReasoningOutputTokens: positive(m, "reasoning_output_tokens"),
		TotalTokens:           positive(m, "total_tokens"),
	}
}
