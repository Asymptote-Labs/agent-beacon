package cmd

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"

	hookdiff "github.com/asymptote-labs/agent-beacon/cli/beacon-hooks/internal/diff"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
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
	one := func(action, category, severity, message string, ev *asymptoteobserve.Event) []normalizedEvent {
		return []normalizedEvent{{action: action, category: category, severity: severity, message: message, event: ev}}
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
		events := one("prompt.submitted", "prompt", "info", "Prompt submitted to "+platform, event)
		if link, ok := handoffLinkEvent(event, opencodePromptText(input)); ok {
			events = append(events, link)
		}
		return events
	case "tool.execute.before":
		setOpencodeTool(event, input, false, platform)
		return one("tool.invoked", "tool", "info", platform+" tool invoked", event)
	case "tool.execute.after":
		setOpencodeTool(event, input, true, platform)
		action, category := opencodeToolAction(input)
		if action == "file.modified" && event.File == nil {
			action, category = "tool.completed", "tool"
		}
		events := one(action, category, "info", opencodeToolMessage(action, platform), event)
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
		severity := "info"
		if firstMap(info, "error") != nil {
			severity = "high"
		}
		return one("agent.response.completed", "session", severity, platform+" assistant response completed", event)
	case "message.part.updated":
		part := firstMap(input, "part")
		if len(part) == 0 {
			part = firstMap(opencodeProperties(input), "part")
		}
		return opencodePartEvents(event, part, platform)
	case "session.created":
		return one("session.started", "session", "info", platform+" session started", event)
	case "session.deleted":
		return one("session.ended", "session", "info", platform+" session deleted", event)
	case "session.status":
		status := firstMap(opencodeProperties(input), "status")
		statusType := getFirstStr(status, "type")
		switch statusType {
		case "idle":
			return one("session.status", "session", "info", platform+" session idle", event)
		case "retry":
			event.Error = &asymptoteobserve.ErrorInfo{Type: "retry"}
			return one("model.retry", "session", "medium", platform+" model retry", event)
		default:
			return one("session.status", "session", "info", platform+" session "+asymptoteobserve.FirstNonEmpty(statusType, "status updated"), event)
		}
	case "session.idle":
		return one("session.status", "session", "info", platform+" session idle", event)
	case "session.error":
		errorInfo := firstMap(opencodeProperties(input), "error")
		if len(errorInfo) > 0 {
			event.Error = &asymptoteobserve.ErrorInfo{Type: asymptoteobserve.FirstNonEmpty(getFirstStr(errorInfo, "name", "type"), "session_error")}
		}
		return one("session.error", "session", "high", platform+" session error", event)
	case "session.diff":
		return opencodeDiffEvents(input, event, platform)
	case "command.execute.before":
		setOpencodeCommand(event, opencodeCommand(input))
		return one("command.invoked", "command", "info", platform+" command invoked", event)
	case "command.executed":
		setOpencodeCommand(event, opencodeCommand(input))
		return one("command.executed", "command", "info", platform+" command executed", event)
	case "permission.asked", "permission.v2.asked":
		properties := opencodeProperties(input)
		action := setEventApproval(event, asymptoteobserve.ApprovalDecisionRequested, getFirstStr(properties, "permission"))
		if tool := opencodeToolName(input); tool != "" {
			event.Tool = &asymptoteobserve.ToolInfo{Name: tool}
		}
		setOpencodePermissionCorrelation(event, properties)
		return one(action, "approval", "info", platform+" permission requested", event)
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
		return one(action, "approval", "info", platform+" permission "+decision, event)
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
		return provider + "/" + model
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
	if provider != "" && name != "" {
		return provider + "/" + name
	}
	return name
}

// setOpencodeTool records an opencode tool call on event: the blocks its name, arguments and
// output spell, the execute_tool gen_ai block, and, once it completed, the diff of a file edit or
// the result of a shell command.
func setOpencodeTool(event *asymptoteobserve.Event, input map[string]interface{}, completed bool, platform string) {
	toolName := opencodeToolName(input)
	toolInput := firstMap(input, "tool_input", "toolInput")
	toolResponse := firstMap(input, "tool_response", "toolResponse")
	tool := toolEventWithResponse(toolName, toolInput, toolResponse)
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
		operation := opencodeFileOperation(toolName)
		if operation == "" {
			tool.File = nil
			if tool.Tool != nil {
				tool.Tool.Path = ""
			}
		} else {
			tool.File = &asymptoteobserve.FileInfo{
				Path:      path,
				Operation: operation,
				Language:  strings.TrimPrefix(filepath.Ext(path), "."),
			}
			if tool.Tool == nil {
				tool.Tool = &asymptoteobserve.ToolInfo{}
			}
			tool.Tool.Name, tool.Tool.Path = toolName, path
		}
	}

	if completed {
		action, _ := opencodeToolAction(input)
		if action == "file.modified" {
			path := opencodeToolPath(toolInput)
			diffText := hookdiff.FromToolResponse(toolName, toolInput, toolResponse)
			if diffText == "" {
				diffText = firstToolString(toolInput, "content", "new_string", "newString")
			}
			if path != "" {
				setDiff(tool, path, diffText)
				tool.File.Operation = opencodeFileOperation(toolName)
			}
		}
		if action == "command.executed" {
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
			tool.Content = retainedContent(string(encoded))
		}
	}
	overlayEvent(event, tool)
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

func opencodeToolAction(input map[string]interface{}) (string, string) {
	name := strings.ToLower(opencodeToolName(input))
	switch {
	case toolNameHasToken(name, "mcp"):
		return "mcp.tool_invoked", "mcp"
	case toolNameHasToken(name, "bash") || toolNameHasToken(name, "shell") || toolNameHasToken(name, "terminal") || name == "powershell":
		return "command.executed", "command"
	case toolNameHasToken(name, "read"):
		return "file.read", "file"
	case toolNameHasToken(name, "edit") || toolNameHasToken(name, "write") || toolNameHasToken(name, "patch") || toolNameHasToken(name, "create") || name == "applypatch" || name == "multiedit":
		return "file.modified", "file"
	default:
		return "tool.completed", "tool"
	}
}

func opencodeFileOperation(name string) string {
	switch {
	case toolNameHasToken(name, "read"), toolNameHasToken(name, "view"), toolNameHasToken(name, "list"):
		return "read"
	case toolNameHasToken(name, "write"), toolNameHasToken(name, "create"):
		return "create"
	case toolNameHasToken(name, "edit"), toolNameHasToken(name, "patch"), strings.EqualFold(name, "applypatch"), strings.EqualFold(name, "multiedit"):
		return "modify"
	default:
		return ""
	}
}

// opencodeToolMessage is the message of an opencode tool call's completion, worded for the
// platform whose plugin reported it (opencode or kilo).
func opencodeToolMessage(action, platform string) string {
	switch action {
	case "command.executed":
		return platform + " shell command executed"
	case "file.read":
		return platform + " file read"
	case "file.modified":
		return platform + " file modified"
	case "mcp.tool_invoked":
		return platform + " MCP tool executed"
	default:
		return platform + " tool completed"
	}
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
// reports none.
func opencodeUsage(input map[string]interface{}) *asymptoteobserve.GenAIUsageInfo {
	tokens := firstMap(input, "tokens")
	usage := &asymptoteobserve.GenAIUsageInfo{}
	count := func(value int) *int64 {
		v := int64(value)
		return &v
	}
	if value, ok := jsonInt(tokens["input"]); ok {
		usage.InputTokens = count(value)
	}
	cache := firstMap(tokens, "cache")
	output, hasOutput := jsonInt(tokens["output"])
	reasoning, hasReasoning := jsonInt(tokens["reasoning"])
	if hasOutput || hasReasoning {
		usage.OutputTokens = count(opencodeOutputTokens(tokens, cache, output, reasoning))
	}
	if hasReasoning {
		usage.Reasoning = &asymptoteobserve.GenAIUsageReasoningInfo{OutputTokens: count(reasoning)}
	}
	if value, ok := jsonInt(cache["read"]); ok {
		usage.CacheRead = &asymptoteobserve.GenAIUsageCacheReadInfo{InputTokens: count(value)}
	}
	if value, ok := jsonInt(cache["write"]); ok {
		usage.CacheCreation = &asymptoteobserve.GenAIUsageCacheCreationInfo{InputTokens: count(value)}
	}
	if value, ok := jsonFloat(input["cost"]); ok {
		usage.CostUSD = &value
	}
	if *usage == (asymptoteobserve.GenAIUsageInfo{}) {
		return nil
	}
	return usage
}

// opencodeOutputTokens returns gen_ai output_tokens for an OpenCode tokens
// object. gen_ai.usage counts reasoning inside output_tokens, with
// reasoning.output_tokens as the subset, and totals leave the subset out so
// it is counted once. OpenCode has stored output both ways. Since v1.3.16 its
// getUsage (packages/opencode/src/session/session.ts) sets output to the
// provider's outputTokens minus reasoningTokens, and the 2.x runtime stores
// visibleOutputTokens, so reasoning has to be added back or it drops out of
// every total. Earlier releases stored outputTokens whole, which already
// holds reasoning, so adding it again would count it twice.
//
// tokens.total settles which shape a message has: OpenCode copies the
// provider's total, which is the full input side plus every output token, so
// it reaches input + cache + output + reasoning only when output left
// reasoning out. A reasoning count above output can only mean the same.
// 2.x step events carry no total at all. Releases before v1.1.57 (February
// 2026) did not either, but a live event is far more likely to come from the
// current runtime, so a missing total is taken as the current shape. The poll
// backfill (cli/beacon/internal/opencodesession) makes the same call, except
// that a stored 1.x message without a total is from those early releases; it
// reads 2.x's session_message rows as the current shape.
func opencodeOutputTokens(tokens, cache map[string]interface{}, output, reasoning int) int {
	if reasoning <= 0 {
		return output
	}
	if reasoning > output {
		return output + reasoning
	}
	total, ok := jsonInt(tokens["total"])
	if !ok || total <= 0 {
		return output + reasoning
	}
	input, _ := jsonInt(tokens["input"])
	cacheRead, _ := jsonInt(cache["read"])
	cacheWrite, _ := jsonInt(cache["write"])
	if total >= input+cacheRead+cacheWrite+output+reasoning {
		return output + reasoning
	}
	return output
}

func opencodePartEvents(base *asymptoteobserve.Event, part map[string]interface{}, platform string) []normalizedEvent {
	if len(part) == 0 {
		return nil
	}
	event := cloneEvent(base)
	partType := getFirstStr(part, "type")
	switch partType {
	case "text", "reasoning":
		text := getFirstStr(part, "text")
		if text == "" {
			return nil
		}
		event.GenAI = nil
		setOutput(event, []interface{}{map[string]interface{}{
			"role":  "assistant",
			"parts": []interface{}{map[string]interface{}{"type": partType, "content": text}},
		}}, text)
		action, message := "agent.response", platform+" assistant response captured"
		if partType == "reasoning" {
			action, message = "agent.reasoning", platform+" agent reasoning captured"
		}
		return []normalizedEvent{{action: action, category: "session", severity: "info", message: message, event: event}}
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
		setOpencodeTool(event, toolPayload, true, platform)
		if status == "error" {
			errText := getFirstStr(state, "error")
			event.Error = &asymptoteobserve.ErrorInfo{Type: "tool_error"}
			if errText != "" {
				addRaw(event, map[string]interface{}{platform + "_tool_error": errText})
				event.Content = retainedContent(errText)
			}
			return []normalizedEvent{{action: "tool.failed", category: "tool", severity: "high", message: platform + " tool failed", event: event}}
		}
		action, category := opencodeToolAction(toolPayload)
		if action == "file.modified" && event.File == nil {
			action, category = "tool.completed", "tool"
		}
		return []normalizedEvent{{action: action, category: category, severity: "info", message: opencodeToolMessage(action, platform), event: event}}
	case "retry":
		event.Error = &asymptoteobserve.ErrorInfo{Type: "model_retry"}
		return []normalizedEvent{{action: "model.retry", category: "session", severity: "medium", message: platform + " model retry", event: event}}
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
		event := cloneEvent(base)
		setDiff(event, path, diffText)
		events = append(events, normalizedEvent{
			action: "file.modified", category: "file", severity: "info",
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
		event := cloneEvent(base)
		event.Command = nil
		event.File = &asymptoteobserve.FileInfo{
			Path:      path,
			Operation: operation,
			Language:  strings.TrimPrefix(filepath.Ext(path), "."),
		}
		events = append(events, normalizedEvent{
			action: "file.modified", category: "file", severity: "info",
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
