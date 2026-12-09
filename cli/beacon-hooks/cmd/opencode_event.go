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
	input, err := readStdinJSON()
	if err != nil {
		outputJSON(emptyResponse)
		return
	}
	sessionID := resolveSessionID(input, "opencode")
	logger := newHookLogger("opencode-event", "opencode", sessionID)
	for _, event := range opencodeEndpointEvents(input, sessionID) {
		if event.action == "" {
			continue
		}
		_ = logger.EndpointEvent(event.action, event.category, event.severity, event.message, event.fields)
	}
	outputJSON(emptyResponse)
}

func opencodeEndpointEvent(input map[string]interface{}, sessionID string) (string, string, string, string, map[string]interface{}) {
	events := opencodeEndpointEvents(input, sessionID)
	if len(events) == 0 {
		return "", "", "", "", nil
	}
	event := events[0]
	return event.action, event.category, event.severity, event.message, event.fields
}

func opencodeEndpointEvents(input map[string]interface{}, sessionID string) []normalizedEvent {
	return opencodeEndpointEventsFor(input, sessionID, "opencode")
}

// opencodeEndpointEventsFor maps a plugin payload onto endpoint events for one platform. Kilo
// shares OpenCode's plugin payloads, so its adapter (kilo-event) calls this with "kilo" and
// gets the same events under raw.kilo and kilo-worded messages.
func opencodeEndpointEventsFor(input map[string]interface{}, sessionID, platform string) []normalizedEvent {
	eventType := getFirstStr(input, "type", "event_type", "hook")
	fields := opencodeBaseFieldsFor(input, sessionID, platform)
	one := func(action, category, severity, message string, values map[string]interface{}) []normalizedEvent {
		return []normalizedEvent{{action: action, category: category, severity: severity, message: message, fields: values}}
	}

	switch eventType {
	case "chat.message":
		if prompt := opencodePromptText(input); prompt != "" {
			setPromptFields(fields, prompt)
		}
		// The user message's id is the prompt's: the store records the same message under it.
		if id := getFirstStr(firstMap(firstMap(input, "output"), "message"), "id"); id != "" {
			fields["prompt"] = mergeNested(fields["prompt"], map[string]interface{}{"id": id})
		}
		events := one("prompt.submitted", "prompt", "info", "Prompt submitted to "+platform, fields)
		if link, ok := handoffLinkEvent(fields, opencodePromptText(input)); ok {
			events = append(events, link)
		}
		return events
	case "tool.execute.before":
		mergeMap(fields, opencodeToolFields(input, false))
		return one("tool.invoked", "tool", "info", platform+" tool invoked", fields)
	case "tool.execute.after":
		mergeMap(fields, opencodeToolFields(input, true))
		action, category := opencodeToolAction(input)
		if action == "file.modified" {
			if _, ok := fields["file"]; !ok {
				action, category = "tool.completed", "tool"
			}
		}
		events := one(action, category, "info", opencodeToolMessageFor(action, platform), fields)
		return append(events, opencodeFileMutationEventsFor(input, fields, platform)...)
	case "message.updated":
		info := firstMap(input, "message_info", "info")
		if len(info) == 0 {
			info = opencodeProperties(input)
			info = firstMap(info, "info")
		}
		if getFirstStr(info, "role") != "assistant" {
			return nil
		}
		mergeMap(fields, opencodeAssistantFields(info))
		severity := "info"
		if firstMap(info, "error") != nil {
			severity = "high"
		}
		return one("agent.response.completed", "session", severity, platform+" assistant response completed", fields)
	case "message.part.updated":
		part := firstMap(input, "part")
		if len(part) == 0 {
			part = firstMap(opencodeProperties(input), "part")
		}
		return opencodePartEventsFor(fields, part, platform)
	case "session.created":
		return one("session.started", "session", "info", platform+" session started", fields)
	case "session.deleted":
		return one("session.ended", "session", "info", platform+" session deleted", fields)
	case "session.status":
		status := firstMap(opencodeProperties(input), "status")
		statusType := getFirstStr(status, "type")
		switch statusType {
		case "idle":
			return one("session.status", "session", "info", platform+" session idle", fields)
		case "retry":
			fields["error"] = map[string]interface{}{"type": "retry"}
			return one("model.retry", "session", "medium", platform+" model retry", fields)
		default:
			return one("session.status", "session", "info", platform+" session "+firstNonEmpty(statusType, "status updated"), fields)
		}
	case "session.idle":
		return one("session.status", "session", "info", platform+" session idle", fields)
	case "session.error":
		errorInfo := firstMap(opencodeProperties(input), "error")
		if len(errorInfo) > 0 {
			fields["error"] = map[string]interface{}{"type": firstNonEmpty(getFirstStr(errorInfo, "name", "type"), "session_error")}
		}
		return one("session.error", "session", "high", platform+" session error", fields)
	case "session.diff":
		return opencodeDiffEventsFor(input, fields, platform)
	case "command.execute.before":
		if command := opencodeCommand(input); command != "" {
			fields["command"] = map[string]interface{}{"command": command}
			fields["tool"] = map[string]interface{}{"name": "command", "command": command}
		}
		return one("command.invoked", "command", "info", platform+" command invoked", fields)
	case "command.executed":
		if command := opencodeCommand(input); command != "" {
			fields["command"] = map[string]interface{}{"command": command}
			fields["tool"] = map[string]interface{}{"name": "command", "command": command}
		}
		return one("command.executed", "command", "info", platform+" command executed", fields)
	case "permission.asked", "permission.v2.asked":
		properties := opencodeProperties(input)
		fields["approval"] = map[string]interface{}{"required": true, "decision": "requested"}
		if permission := getFirstStr(properties, "permission"); permission != "" {
			fields["approval"].(map[string]interface{})["reason"] = permission
		}
		if tool := opencodeToolName(input); tool != "" {
			fields["tool"] = map[string]interface{}{"name": tool}
		}
		mergeMap(fields, opencodePermissionCorrelation(properties))
		return one("approval.requested", "approval", "info", platform+" permission requested", fields)
	case "permission.replied", "permission.updated", "permission.v2.replied":
		properties := opencodeProperties(input)
		decision := opencodeDecision(input)
		if decision == "" {
			decision = "unknown"
		}
		fields["approval"] = map[string]interface{}{"required": true, "decision": decision}
		if tool := opencodeToolName(input); tool != "" {
			fields["tool"] = map[string]interface{}{"name": tool}
		}
		mergeMap(fields, opencodePermissionCorrelation(properties))
		action := opencodeApprovalAction(decision)
		return one(action, "approval", "info", platform+" permission "+decision, fields)
	default:
		return nil
	}
}

func supportedOpenCodeEventTypes() []string {
	return []string{
		"chat.message",
		"command.execute.before",
		"command.executed",
		"message.part.delta",
		"message.part.updated",
		"message.updated",
		"permission.asked",
		"permission.replied",
		"permission.updated",
		"permission.v2.asked",
		"permission.v2.replied",
		"session.created",
		"session.deleted",
		"session.diff",
		"session.error",
		"session.idle",
		"session.status",
		"tool.execute.after",
		"tool.execute.before",
	}
}

func opencodeBaseFields(input map[string]interface{}, sessionID string) map[string]interface{} {
	return opencodeBaseFieldsFor(input, sessionID, "opencode")
}

func opencodeBaseFieldsFor(input map[string]interface{}, sessionID, platform string) map[string]interface{} {
	fields := sessionFields(sessionID, input)
	applyWorkspaceFields(fields, input, "")
	fields["raw"] = map[string]interface{}{platform: input}
	if model := opencodeModel(input); model != "" {
		fields["model"] = model
	}
	return fields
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
		provider = firstNonEmpty(provider, getFirstStr(nested, "providerID", "provider_id", "provider"))
		name = getFirstStr(nested, "modelID", "model_id", "id", "name")
	}
	if provider != "" && name != "" {
		return provider + "/" + name
	}
	return name
}

func opencodeToolFields(input map[string]interface{}, completed bool) map[string]interface{} {
	toolName := opencodeToolName(input)
	toolInput := firstMap(input, "tool_input", "toolInput")
	toolResponse := firstMap(input, "tool_response", "toolResponse")
	fields := toolFieldsWithResponse(toolName, toolInput, toolResponse)
	callID := toolCallIDFromEnvelope(input)
	call := map[string]interface{}{}
	if len(toolInput) > 0 {
		call["arguments"] = toolInput
	}
	if completed && len(toolResponse) > 0 {
		if output, ok := toolResponse["output"]; ok {
			call["result"] = output
		} else {
			call["result"] = toolResponse
		}
	}
	if callID != "" {
		call["id"] = callID
	}
	genAI := map[string]interface{}{
		"operation": map[string]interface{}{"name": "execute_tool"},
		"tool": map[string]interface{}{
			"name": toolName,
			"call": call,
		},
	}
	fields["gen_ai"] = genAI
	if duration, ok := firstToolIntAcross([]map[string]interface{}{input}, "duration_ms", "durationMs"); ok {
		fields["tool"] = mergeNested(fields["tool"], map[string]interface{}{"duration_ms": duration})
	}

	if path := opencodeToolPath(toolInput); path != "" {
		operation := opencodeFileOperation(toolName)
		if operation == "" {
			delete(fields, "file")
			if tool, ok := fields["tool"].(map[string]interface{}); ok {
				delete(tool, "path")
			}
		} else {
			fields["file"] = map[string]interface{}{
				"path":      path,
				"operation": operation,
				"language":  strings.TrimPrefix(filepath.Ext(path), "."),
			}
			fields["tool"] = mergeNested(fields["tool"], map[string]interface{}{"name": toolName, "path": path})
		}
	}

	if completed {
		if action, _ := opencodeToolAction(input); action == "file.modified" {
			path := opencodeToolPath(toolInput)
			diffText := hookdiff.FromToolResponse(toolName, toolInput, toolResponse)
			if diffText == "" {
				diffText = firstToolString(toolInput, "content", "new_string", "newString")
			}
			if path != "" {
				mergeMap(fields, diffFields(path, diffText))
				file := fields["file"].(map[string]interface{})
				file["operation"] = opencodeFileOperation(toolName)
			}
		}
		if action, _ := opencodeToolAction(input); action == "command.executed" {
			command := normalizeToolString(asymptoteobserve.ToolCommandLine(toolName, toolInput))
			commandFields := map[string]interface{}{"command": command}
			if output, ok := toolResponse["output"]; ok {
				commandFields["output"] = output
			}
			if duration, ok := firstToolIntAcross([]map[string]interface{}{input}, "duration_ms", "durationMs"); ok {
				commandFields["duration_ms"] = duration
			}
			if metadata := firstMap(toolResponse, "metadata"); len(metadata) > 0 {
				if exitCode, ok := firstToolIntAcross([]map[string]interface{}{metadata}, "exit", "exit_code", "exitCode", "status"); ok {
					commandFields["exit_code"] = exitCode
				}
			}
			fields["command"] = commandFields
		}
	}
	if _, hasContent := fields["content"]; !hasContent {
		if encoded, err := json.Marshal(map[string]interface{}{"input": toolInput, "response": toolResponse}); err == nil && len(encoded) > 0 {
			fields["content"] = retainedContentFields(string(encoded))
		}
	}
	return fields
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

func opencodeToolMessage(action string) string {
	return opencodeToolMessageFor(action, "opencode")
}

func opencodeToolMessageFor(action, platform string) string {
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

func opencodeAssistantFields(info map[string]interface{}) map[string]interface{} {
	fields := map[string]interface{}{}
	if model := opencodeModel(info); model != "" {
		fields["model"] = model
	}
	genAI := map[string]interface{}{}
	response := map[string]interface{}{}
	if finish := getFirstStr(info, "finish"); finish != "" {
		response["finish_reasons"] = []interface{}{finish}
	}
	if id := getFirstStr(info, "id"); id != "" {
		response["id"] = id
	}
	if len(response) > 0 {
		genAI["response"] = response
	}
	if usage := opencodeUsage(info); len(usage) > 0 {
		genAI["usage"] = usage
	}
	if len(genAI) > 0 {
		fields["gen_ai"] = genAI
	}
	if errInfo := firstMap(info, "error"); len(errInfo) > 0 {
		fields["error"] = map[string]interface{}{"type": firstNonEmpty(getFirstStr(errInfo, "name", "type"), "assistant_error")}
	}
	return fields
}

func opencodeUsage(input map[string]interface{}) map[string]interface{} {
	tokens := firstMap(input, "tokens")
	usage := map[string]interface{}{}
	if value, ok := jsonInt(tokens["input"]); ok {
		usage["input_tokens"] = value
	}
	cache := firstMap(tokens, "cache")
	output, hasOutput := jsonInt(tokens["output"])
	reasoning, hasReasoning := jsonInt(tokens["reasoning"])
	if hasOutput || hasReasoning {
		usage["output_tokens"] = opencodeOutputTokens(tokens, cache, output, reasoning)
	}
	if hasReasoning {
		usage["reasoning"] = map[string]interface{}{"output_tokens": reasoning}
	}
	if value, ok := jsonInt(cache["read"]); ok {
		usage["cache_read"] = map[string]interface{}{"input_tokens": value}
	}
	if value, ok := jsonInt(cache["write"]); ok {
		usage["cache_creation"] = map[string]interface{}{"input_tokens": value}
	}
	if value, ok := jsonFloat(input["cost"]); ok {
		usage["cost_usd"] = value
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

func opencodePartEvents(base map[string]interface{}, part map[string]interface{}) []normalizedEvent {
	return opencodePartEventsFor(base, part, "opencode")
}

func opencodePartEventsFor(base map[string]interface{}, part map[string]interface{}, platform string) []normalizedEvent {
	if len(part) == 0 {
		return nil
	}
	fields := cloneFields(base)
	partType := getFirstStr(part, "type")
	switch partType {
	case "text", "reasoning":
		text := getFirstStr(part, "text")
		if text == "" {
			return nil
		}
		fields["gen_ai"] = map[string]interface{}{
			"output": map[string]interface{}{
				"messages": []interface{}{map[string]interface{}{
					"role":  "assistant",
					"parts": []interface{}{map[string]interface{}{"type": partType, "content": text}},
				}},
			},
		}
		fields["content"] = retainedContentFields(text)
		action, message := "agent.response", platform+" assistant response captured"
		if partType == "reasoning" {
			action, message = "agent.reasoning", platform+" agent reasoning captured"
		}
		return []normalizedEvent{{action: action, category: "session", severity: "info", message: message, fields: fields}}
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
			"session_id":    getFirstStr(part, "sessionID", "session_id"),
			"tool_name":     getFirstStr(part, "tool"),
			"call_id":       getFirstStr(part, "callID", "call_id"),
			"tool_input":    toolInput,
			"tool_response": response,
		}
		if start, ok := jsonInt(firstMap(state, "time")["start"]); ok {
			if end, ok := jsonInt(firstMap(state, "time")["end"]); ok && end >= start {
				toolPayload["duration_ms"] = end - start
			}
		}
		mergeMap(fields, opencodeToolFields(toolPayload, true))
		if status == "error" {
			errText := getFirstStr(state, "error")
			fields["error"] = map[string]interface{}{"type": "tool_error"}
			if errText != "" {
				fields["raw"] = mergeNested(fields["raw"], map[string]interface{}{platform + "_tool_error": errText})
				fields["content"] = retainedContentFields(errText)
			}
			return []normalizedEvent{{action: "tool.failed", category: "tool", severity: "high", message: platform + " tool failed", fields: fields}}
		}
		action, category := opencodeToolAction(toolPayload)
		if action == "file.modified" {
			if _, ok := fields["file"]; !ok {
				action, category = "tool.completed", "tool"
			}
		}
		return []normalizedEvent{{action: action, category: category, severity: "info", message: opencodeToolMessageFor(action, platform), fields: fields}}
	case "retry":
		fields["error"] = map[string]interface{}{"type": "model_retry"}
		return []normalizedEvent{{action: "model.retry", category: "session", severity: "medium", message: platform + " model retry", fields: fields}}
	default:
		return nil
	}
}

func opencodeDiffEvents(input map[string]interface{}, base map[string]interface{}) []normalizedEvent {
	return opencodeDiffEventsFor(input, base, "opencode")
}

func opencodeDiffEventsFor(input map[string]interface{}, base map[string]interface{}, platform string) []normalizedEvent {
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
		fields := cloneFields(base)
		mergeMap(fields, diffFields(path, diffText))
		events = append(events, normalizedEvent{
			action: "file.modified", category: "file", severity: "info",
			message: platform + " session diff observed", fields: fields,
		})
	}
	return events
}

func opencodeFileMutationEvents(input map[string]interface{}, base map[string]interface{}) []normalizedEvent {
	return opencodeFileMutationEventsFor(input, base, "opencode")
}

func opencodeFileMutationEventsFor(input map[string]interface{}, base map[string]interface{}, platform string) []normalizedEvent {
	command, _ := base["command"].(map[string]interface{})
	exitCode, ok := jsonInt(command["exit_code"])
	if !ok || exitCode != 0 {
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
		operation := firstNonEmpty(getFirstStr(mutation, "operation"), "modify")
		if path == "" {
			continue
		}
		fields := cloneFields(base)
		delete(fields, "command")
		fields["file"] = map[string]interface{}{
			"path":      path,
			"operation": operation,
			"language":  strings.TrimPrefix(filepath.Ext(path), "."),
		}
		events = append(events, normalizedEvent{
			action: "file.modified", category: "file", severity: "info",
			message: platform + " file " + operation + " observed", fields: fields,
		})
	}
	return events
}

func opencodeApprovalAction(decision string) string {
	switch strings.ToLower(strings.TrimSpace(decision)) {
	case "once", "always", "accepted", "accept", "allow", "allowed", "approve", "approved":
		return "approval.allowed"
	case "reject", "rejected", "deny", "denied", "timeout":
		return "approval.denied"
	default:
		return "approval.requested"
	}
}

func opencodePermissionCorrelation(properties map[string]interface{}) map[string]interface{} {
	toolRef := firstMap(properties, "tool")
	callID := getFirstStr(toolRef, "callID", "call_id")
	if callID == "" {
		return nil
	}
	toolName := getFirstStr(properties, "permission")
	fields := map[string]interface{}{
		"gen_ai": map[string]interface{}{
			"operation": map[string]interface{}{"name": "execute_tool"},
			"tool": map[string]interface{}{
				"name": toolName,
				"call": map[string]interface{}{"id": callID},
			},
		},
	}
	if toolName != "" {
		fields["tool"] = map[string]interface{}{"name": toolName}
	}
	return fields
}

func opencodeProperties(input map[string]interface{}) map[string]interface{} {
	if properties := firstMap(input, "properties", "data"); len(properties) > 0 {
		return properties
	}
	event := firstMap(input, "event")
	return firstMap(event, "properties", "data")
}
