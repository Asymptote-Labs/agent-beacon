package cmd

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	hookdiff "github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/diff"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/toolclass"
	"github.com/spf13/cobra"
)

var opencodeEventCmd = &cobra.Command{
	Use:   "opencode-event",
	Short: "Record opencode plugin telemetry",
	Long:  `opencode-event receives raw Beacon opencode plugin payloads and writes local endpoint telemetry.`,
	Run:   runOpenCodeEvent,
}

func init() {
	rootCmd.AddCommand(opencodeEventCmd)
}

func runOpenCodeEvent(cmd *cobra.Command, args []string) {
	recordRuntimeEnvelope("opencode", opencodeEndpointEvents)
	outputJSON(emptyResponse)
}

func opencodeEndpointEvents(input map[string]interface{}, sessionID string) []normalizedEvent {
	return opencodeEndpointEventsFor(input, sessionID, "opencode")
}

// opencodeEndpointEventsFor maps a plugin payload onto endpoint events for one platform. Kilo
// shares OpenCode's plugin payloads, so its adapter (kilo-event) calls this with "kilo" and
// gets the same events under raw.kilo and kilo-worded messages.
func opencodeEndpointEventsFor(input map[string]interface{}, sessionID, platform string) []normalizedEvent {
	eventType := getFirstStr(input, "type", "event_type", "hook")
	event := opencodeBaseEvent(input, sessionID, platform)
	one := func(action, severity, message string, ev *asymptoteobserve.Event) []normalizedEvent {
		return []normalizedEvent{{action: action, severity: severity, message: message, event: ev}}
	}

	switch eventType {
	case "chat.message":
		if prompt := opencodePromptText(input); prompt != "" {
			setPrompt(event, prompt)
		}
		// The user message's id is the prompt's: the store records the same message under it.
		if id := getFirstStr(firstMap(firstMap(input, "output"), "message"), "id"); id != "" {
			if event.Prompt == nil {
				event.Prompt = &asymptoteobserve.PromptInfo{}
			}
			event.Prompt.ID = id
		}
		events := one("prompt.submitted", "info", "Prompt submitted to "+platform, event)
		if link, ok := handoffLinkEvent(event, opencodePromptText(input)); ok {
			events = append(events, link)
		}
		return events
	case "tool.execute.before":
		setOpencodeTool(event, input, false, false, platform)
		return one("tool.invoked", "info", platform+" tool invoked", event)
	case "tool.execute.after":
		class := opencodeToolClass(event, setOpencodeTool(event, input, true, false, platform), platform)
		events := one(class.Action, string(class.Severity), class.Message, event)
		return append(events, opencodeFileMutationEvents(input, event, platform)...)
	case "message.updated":
		info := firstMap(input, "message_info", "info")
		if len(info) == 0 {
			info = opencodeProperties(input)
			info = firstMap(info, "info")
		}
		if getFirstStr(info, "role") != "assistant" {
			return nil
		}
		setOpencodeAssistant(event, info)
		// The completion carries the request's usage, not the answer (the text parts are recorded
		// as agent.message); the action table files it under the session, as EventKind reads it.
		severity := "info"
		if firstMap(info, "error") != nil {
			severity = "high"
		}
		return one("agent.response.completed", severity, platform+" assistant response completed", event)
	case "message.part.updated":
		part := firstMap(input, "part")
		if len(part) == 0 {
			part = firstMap(opencodeProperties(input), "part")
		}
		return opencodePartEvents(event, part, platform)
	case "session.created":
		return one("session.started", "info", platform+" session started", event)
	case "session.deleted":
		return one("session.ended", "info", platform+" session deleted", event)
	case "session.status":
		status := firstMap(opencodeProperties(input), "status")
		statusType := getFirstStr(status, "type")
		switch statusType {
		case "idle":
			return one("session.status", "info", platform+" session idle", event)
		case "retry":
			event.Error = &asymptoteobserve.ErrorInfo{Type: "retry"}
			return one("model.retry", "medium", platform+" model retry", event)
		default:
			return one("session.status", "info", platform+" session "+asymptoteobserve.FirstNonEmpty(statusType, "status updated"), event)
		}
	case "session.idle":
		return one("session.status", "info", platform+" session idle", event)
	case "session.error":
		errorInfo := firstMap(opencodeProperties(input), "error")
		if len(errorInfo) > 0 {
			event.Error = &asymptoteobserve.ErrorInfo{Type: asymptoteobserve.FirstNonEmpty(getFirstStr(errorInfo, "name", "type"), "session_error")}
		}
		return one("session.error", "high", platform+" session error", event)
	case "session.diff":
		return opencodeDiffEvents(input, event, platform)
	case "command.execute.before":
		setOpencodeCommand(event, opencodeCommand(input))
		return one("command.invoked", "info", platform+" command invoked", event)
	case "command.executed":
		setOpencodeCommand(event, opencodeCommand(input))
		return one("command.executed", "info", platform+" command executed", event)
	case "permission.asked", "permission.v2.asked":
		properties := opencodeProperties(input)
		action := setEventApproval(event, asymptoteobserve.ApprovalDecisionRequested, getFirstStr(properties, "permission"))
		if tool := opencodeToolName(input); tool != "" {
			event.Tool = &asymptoteobserve.ToolInfo{Name: tool}
		}
		setOpencodePermissionCorrelation(event, properties)
		return one(action, "info", platform+" permission requested", event)
	case "permission.replied", "permission.updated", "permission.v2.replied":
		properties := opencodeProperties(input)
		decision := strings.TrimSpace(opencodeDecision(input))
		if decision == "" {
			decision = asymptoteobserve.ApprovalDecisionUnknown
		}
		action := setEventApproval(event, decision, "")
		if tool := opencodeToolName(input); tool != "" {
			event.Tool = &asymptoteobserve.ToolInfo{Name: tool}
		}
		setOpencodePermissionCorrelation(event, properties)
		return one(action, "info", platform+" permission "+decision, event)
	default:
		return nil
	}
}

// setOpencodeCommand records a slash command opencode ran as both its command and its tool, so
// the event reads as command activity to rules that ask either block.
func setOpencodeCommand(event *asymptoteobserve.Event, command string) {
	if command == "" {
		return
	}
	event.Command = &asymptoteobserve.CommandInfo{Command: command}
	event.Tool = &asymptoteobserve.ToolInfo{Name: "command", Command: command}
}

func opencodeBaseEvent(input map[string]interface{}, sessionID, platform string) *asymptoteobserve.Event {
	event := sessionEventForPlatform(sessionID, input, platform)
	event.Raw = map[string]interface{}{platform: input}
	event.Model = opencodeModel(input)
	return event
}

func opencodePromptText(input map[string]interface{}) string {
	if prompt := getFirstStr(input, "prompt", "text", "user_prompt"); prompt != "" {
		return prompt
	}
	output, _ := input["output"].(map[string]interface{})
	parts, _ := output["parts"].([]interface{})
	var values []string
	for _, part := range parts {
		partMap, ok := part.(map[string]interface{})
		if !ok {
			continue
		}
		switch getFirstStr(partMap, "type") {
		case "text":
			if text := getFirstStr(partMap, "text"); text != "" {
				values = append(values, text)
			}
		case "file":
			if file := getFirstStr(partMap, "filename", "url"); file != "" {
				values = append(values, file)
			}
		case "agent", "subtask":
			if name := getFirstStr(partMap, "name", "description"); name != "" {
				values = append(values, name)
			}
		}
	}
	return strings.Join(values, "\n")
}

func opencodeModel(input map[string]interface{}) string {
	if model := getFirstStr(input, "model"); model != "" {
		return model
	}
	if provider, model := getFirstStr(input, "providerID", "provider_id"), getFirstStr(input, "modelID", "model_id"); provider != "" && model != "" {
		return asymptoteobserve.JoinModelProvider(provider, model)
	}
	model, _ := input["model_info"].(map[string]interface{})
	if model == nil {
		model, _ = input["modelInfo"].(map[string]interface{})
	}
	if model == nil {
		model = firstMap(opencodeProperties(input), "info")
	}
	provider := getFirstStr(model, "providerID", "provider_id", "provider")
	name := getFirstStr(model, "modelID", "model_id")
	if name == "" {
		nested := firstMap(model, "model")
		provider = asymptoteobserve.FirstNonEmpty(provider, getFirstStr(nested, "providerID", "provider_id", "provider"))
		name = getFirstStr(nested, "modelID", "model_id", "id", "name")
	}
	if name == "" {
		return ""
	}
	return asymptoteobserve.JoinModelProvider(provider, name)
}

// setOpencodeTool records an opencode tool call on event: the blocks its name, arguments and
// output spell, the execute_tool gen_ai block, and, once it completed, the diff of a file edit (not
// for a call that failed, which changed nothing) or the result of a shell command. It returns the
// call's class under platform's table (toolclass.OpenCode, worded for Kilo when Kilo's plugin
// reported it), as it would be had it not failed.
func setOpencodeTool(event *asymptoteobserve.Event, input map[string]interface{}, completed, failed bool, platform string) toolclass.Class {
	toolName := opencodeToolName(input)
	toolInput := firstMap(input, "tool_input", "toolInput")
	toolResponse := firstMap(input, "tool_response", "toolResponse")
	tool, class := classifiedToolEvent(hookToolTable(platform), toolName, toolInput, toolResponse)
	call := &asymptoteobserve.GenAIToolCallInfo{}
	if len(toolInput) > 0 {
		call.Arguments = toolInput
	}
	if completed && len(toolResponse) > 0 {
		if output, ok := toolResponse["output"]; ok {
			call.Result = output
		} else {
			call.Result = toolResponse
		}
	}
	tool.GenAI = &asymptoteobserve.GenAIInfo{
		Operation: &asymptoteobserve.GenAIOperationInfo{Name: "execute_tool"},
		Tool:      &asymptoteobserve.GenAIToolInfo{Name: toolName, Call: call},
	}
	setToolCallID(tool, input, platform)
	// opencode reports how long a call took; the event has no tool field for it, so it stays
	// under raw where it has always been written.
	duration, hasDuration := firstToolIntAcross([]map[string]interface{}{input}, "duration_ms", "durationMs")
	if hasDuration {
		tool.Raw = map[string]interface{}{"tool": map[string]interface{}{"duration_ms": duration}}
	}

	if path := opencodeToolPath(toolInput); path != "" {
		if !class.Kind.IsFile() {
			tool.File = nil
			if tool.Tool != nil {
				tool.Tool.Path = ""
			}
		} else {
			tool.File = &asymptoteobserve.FileInfo{
				Path:      path,
				Operation: class.Kind.FileOperation(),
				Language:  strings.TrimPrefix(filepath.Ext(path), "."),
			}
			if tool.Tool == nil {
				tool.Tool = &asymptoteobserve.ToolInfo{}
			}
			tool.Tool.Name, tool.Tool.Path = toolName, path
		}
	}

	if completed {
		if class.Kind.WritesFile() && !failed {
			path := opencodeToolPath(toolInput)
			diffText := hookdiff.FromToolResponse(toolName, toolInput, toolResponse)
			if diffText == "" {
				diffText = firstToolString(toolInput, "content", "new_string", "newString")
			}
			if path != "" {
				setDiff(tool, path, diffText)
				tool.File.Operation = class.Kind.FileOperation()
			}
		}
		if class.Kind == toolclass.Command {
			command := &asymptoteobserve.CommandInfo{Command: normalizeToolString(asymptoteobserve.ToolCommandLine(toolName, toolInput))}
			if output, ok := toolResponse["output"].(string); ok {
				command.Output = output
			}
			if hasDuration {
				command.DurationMS = int64(duration)
			}
			if metadata := firstMap(toolResponse, "metadata"); len(metadata) > 0 {
				if exitCode, ok := firstToolIntAcross([]map[string]interface{}{metadata}, "exit", "exit_code", "exitCode", "status"); ok {
					command.ExitCode = &exitCode
				}
			}
			tool.Command = command
		}
	}
	if tool.Content == nil {
		if encoded, err := json.Marshal(map[string]interface{}{"input": toolInput, "response": toolResponse}); err == nil && len(encoded) > 0 {
			tool.Content = asymptoteobserve.ContentMarker(string(encoded))
		}
	}
	overlayEvent(event, tool)
	return class
}

func opencodeCommand(input map[string]interface{}) string {
	if command := getFirstStr(input, "command", "cmd", "command_name"); command != "" {
		if args := getFirstStr(input, "arguments"); args != "" {
			return strings.TrimSpace(command + " " + args)
		}
		return command
	}
	properties := opencodeProperties(input)
	command := getFirstStr(properties, "command", "cmd", "name")
	if args := getFirstStr(properties, "arguments"); args != "" {
		command = strings.TrimSpace(command + " " + args)
	}
	return command
}

func opencodeToolName(input map[string]interface{}) string {
	if tool := getFirstStr(input, "tool", "tool_name", "toolName"); tool != "" {
		return tool
	}
	properties := opencodeProperties(input)
	if tool := getFirstStr(properties, "tool", "tool_name", "toolName", "permission"); tool != "" {
		return tool
	}
	part := firstMap(input, "part")
	return getFirstStr(part, "tool")
}

func opencodeDecision(input map[string]interface{}) string {
	if decision := getFirstStr(input, "decision", "status", "reply"); decision != "" {
		return decision
	}
	properties := opencodeProperties(input)
	return getFirstStr(properties, "decision", "status", "reply")
}

// opencodeToolClass is the class an opencode tool event is recorded under: a file kind that names
// no file is a plain tool, since a file action with no file is a row every file-scoped query
// matches and none can explain. platform is the runtime whose plugin reported the call, so a Kilo
// call keeps saying Kilo in its message.
func opencodeToolClass(event *asymptoteobserve.Event, class toolclass.Class, platform string) toolclass.Class {
	if class.Kind.IsFile() && event.File == nil {
		return hookToolTable(platform).Of(toolclass.Tool, class.Failed)
	}
	return class
}

func opencodeToolPath(input map[string]interface{}) string {
	return hookdiff.NormalizePath(firstToolString(input, "file_path", "filePath", "path", "target", "destination"))
}

// setOpencodeAssistant records a completed assistant message on event: its model, response id and
// finish reason, its token usage, and the error it ended with.
func setOpencodeAssistant(event *asymptoteobserve.Event, info map[string]interface{}) {
	if model := opencodeModel(info); model != "" {
		event.Model = model
	}
	genAI := &asymptoteobserve.GenAIInfo{}
	response := &asymptoteobserve.GenAIResponseInfo{}
	if finish := getFirstStr(info, "finish"); finish != "" {
		response.FinishReasons = []string{finish}
	}
	response.ID = getFirstStr(info, "id")
	if response.ID != "" || response.FinishReasons != nil {
		genAI.Response = response
	}
	genAI.Usage = opencodeUsage(info)
	if genAI.Response != nil || genAI.Usage != nil {
		event.GenAI = genAI
	}
	if errInfo := firstMap(info, "error"); len(errInfo) > 0 {
		event.Error = &asymptoteobserve.ErrorInfo{Type: asymptoteobserve.FirstNonEmpty(getFirstStr(errInfo, "name", "type"), "assistant_error")}
	}
}

// opencodeUsage is an opencode message's token counts and cost as gen_ai.usage, or nil when it
// reports none. A live event's count with no total is the current runtime's shape, so output is
// read with legacyWithoutTotal false (asymptoteobserve.OpenCodeOutputTokens).
func opencodeUsage(input map[string]interface{}) *asymptoteobserve.GenAIUsageInfo {
	tokens := firstMap(input, "tokens")
	cache := firstMap(tokens, "cache")
	count := func(m map[string]interface{}, key string) int64 {
		value, _ := jsonInt(m[key])
		return int64(value)
	}
	cost, _ := jsonFloat(input["cost"])
	return asymptoteobserve.OpenCodeUsage(asymptoteobserve.OpenCodeTokens{
		Input:      count(tokens, "input"),
		Output:     count(tokens, "output"),
		Reasoning:  count(tokens, "reasoning"),
		CacheRead:  count(cache, "read"),
		CacheWrite: count(cache, "write"),
		Total:      count(tokens, "total"),
	}, cost, false)
}

func opencodePartEvents(base *asymptoteobserve.Event, part map[string]interface{}, platform string) []normalizedEvent {
	if len(part) == 0 {
		return nil
	}
	event := new(asymptoteobserve.CloneEvent(*base))
	partType := getFirstStr(part, "type")
	switch partType {
	case "text":
		text := getFirstStr(part, "text")
		event.GenAI = nil
		if reply := assistantMessageEvent(event, text); reply.action != "" {
			return []normalizedEvent{reply}
		}
		return nil
	case "reasoning":
		text := getFirstStr(part, "text")
		if text == "" {
			return nil
		}
		event.GenAI = nil
		setOutput(event, []interface{}{map[string]interface{}{
			"role":  "assistant",
			"parts": []interface{}{map[string]interface{}{"type": partType, "content": text}},
		}}, text)
		return []normalizedEvent{{action: "agent.reasoning", severity: "info", message: platform + " agent reasoning captured", event: event}}
	case "tool":
		state := firstMap(part, "state")
		status := getFirstStr(state, "status")
		if status != "completed" && status != "error" {
			return nil
		}
		toolInput := firstMap(state, "input")
		response := map[string]interface{}{}
		if output, ok := state["output"]; ok {
			response["output"] = output
		}
		if metadata := firstMap(state, "metadata"); len(metadata) > 0 {
			response["metadata"] = metadata
		}
		toolPayload := map[string]interface{}{
			"type":          "tool.execute.after",
			"session_id":    getFirstID(part, "sessionID", "session_id"),
			"tool_name":     getFirstStr(part, "tool"),
			"call_id":       getFirstID(part, "callID", "call_id"),
			"tool_input":    toolInput,
			"tool_response": response,
		}
		if start, ok := jsonInt(firstMap(state, "time")["start"]); ok {
			if end, ok := jsonInt(firstMap(state, "time")["end"]); ok && end >= start {
				toolPayload["duration_ms"] = end - start
			}
		}
		failed := status == "error"
		class := setOpencodeTool(event, toolPayload, true, failed, platform)
		if failed {
			errText := getFirstStr(state, "error")
			event.Error = &asymptoteobserve.ErrorInfo{Type: "tool_error"}
			if errText != "" {
				addRaw(event, map[string]interface{}{platform + "_tool_error": errText})
				event.Content = asymptoteobserve.ContentMarker(errText)
			}
			class = hookToolTable(platform).Of(class.Kind, true)
			return []normalizedEvent{{action: class.Action, severity: string(class.Severity), message: class.Message, event: event}}
		}
		class = opencodeToolClass(event, class, platform)
		return []normalizedEvent{{action: class.Action, severity: string(class.Severity), message: class.Message, event: event}}
	case "retry":
		event.Error = &asymptoteobserve.ErrorInfo{Type: "model_retry"}
		return []normalizedEvent{{action: "model.retry", severity: "medium", message: platform + " model retry", event: event}}
	default:
		return nil
	}
}

func opencodeDiffEvents(input map[string]interface{}, base *asymptoteobserve.Event, platform string) []normalizedEvent {
	properties := opencodeProperties(input)
	rawDiff, ok := properties["diff"]
	if !ok {
		rawDiff = input["diff"]
	}
	items, ok := rawDiff.([]interface{})
	if !ok || len(items) == 0 {
		return nil
	}
	var events []normalizedEvent
	for _, item := range items {
		diffItem, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		path := getFirstStr(diffItem, "file", "path", "file_path", "filePath")
		before, after := getFirstStr(diffItem, "before"), getFirstStr(diffItem, "after")
		additions, _ := jsonInt(diffItem["additions"])
		deletions, _ := jsonInt(diffItem["deletions"])
		if path == "" || (before == after && additions == 0 && deletions == 0) {
			continue
		}
		diffText := ""
		if before != "" || after != "" {
			diffText = fmt.Sprintf("--- before\n%s\n+++ after\n%s", before, after)
		}
		event := new(asymptoteobserve.CloneEvent(*base))
		setDiff(event, path, diffText)
		events = append(events, normalizedEvent{
			action: "file.modified", severity: "info",
			message: platform + " session diff observed", event: event,
		})
	}
	return events
}

func opencodeFileMutationEvents(input map[string]interface{}, base *asymptoteobserve.Event, platform string) []normalizedEvent {
	if base.Command == nil || base.Command.ExitCode == nil || *base.Command.ExitCode != 0 {
		return nil
	}
	items, _ := input["file_mutations"].([]interface{})
	if len(items) == 0 {
		return nil
	}
	var events []normalizedEvent
	for _, item := range items {
		mutation, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		path := getFirstStr(mutation, "path", "file", "filePath", "file_path")
		operation := asymptoteobserve.FirstNonEmpty(getFirstStr(mutation, "operation"), "modify")
		if path == "" {
			continue
		}
		event := new(asymptoteobserve.CloneEvent(*base))
		event.Command = nil
		event.File = &asymptoteobserve.FileInfo{
			Path:      path,
			Operation: operation,
			Language:  strings.TrimPrefix(filepath.Ext(path), "."),
		}
		events = append(events, normalizedEvent{
			action: "file.modified", severity: "info",
			message: platform + " file " + operation + " observed", event: event,
		})
	}
	return events
}

// setOpencodePermissionCorrelation names the tool call a permission request or reply is about, so
// the approval joins to the call it decided.
func setOpencodePermissionCorrelation(event *asymptoteobserve.Event, properties map[string]interface{}) {
	toolRef := firstMap(properties, "tool")
	callID := getFirstID(toolRef, "callID", "call_id")
	if callID == "" {
		return
	}
	toolName := getFirstStr(properties, "permission")
	event.GenAI = &asymptoteobserve.GenAIInfo{
		Operation: &asymptoteobserve.GenAIOperationInfo{Name: "execute_tool"},
		Tool: &asymptoteobserve.GenAIToolInfo{
			Name: toolName,
			Call: &asymptoteobserve.GenAIToolCallInfo{ID: callID},
		},
	}
	if toolName != "" {
		event.Tool = &asymptoteobserve.ToolInfo{Name: toolName}
	}
}

func opencodeProperties(input map[string]interface{}) map[string]interface{} {
	if properties := firstMap(input, "properties", "data"); len(properties) > 0 {
		return properties
	}
	event := firstMap(input, "event")
	return firstMap(event, "properties", "data")
}
