package cmd

import (
	"github.com/asymptote-labs/agent-beacon/cli/beacon-hooks/internal/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon-hooks/internal/logging"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/diff"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/toolclass"
)

func cascadeActionName(input map[string]interface{}) string {
	return getFirstStr(input, "agent_action_name", "hook_event_name", "hookEventName")
}

func cascadeExecutionID(input map[string]interface{}) string {
	return getFirstStr(input, "execution_id", "executionId")
}

func cascadeToolInfo(input map[string]interface{}) map[string]interface{} {
	if info, ok := input["tool_info"].(map[string]interface{}); ok {
		return info
	}
	if info, ok := input["toolInfo"].(map[string]interface{}); ok {
		return info
	}
	return nil
}

func cascadePrompt(input map[string]interface{}) string {
	if info := cascadeToolInfo(input); info != nil {
		if prompt := firstToolString(info, "user_prompt", "userPrompt", "prompt", "text"); prompt != "" {
			return prompt
		}
	}
	return getFirstStr(input, "user_prompt", "userPrompt", "prompt", "text")
}

func cascadeToolName(input map[string]interface{}) string {
	if info := cascadeToolInfo(input); info != nil {
		if name := firstToolString(info, "tool_name", "toolName", "name", "command_name"); name != "" {
			return name
		}
	}
	switch cascadeActionName(input) {
	case "post_run_command", "pre_run_command":
		return "run_command"
	case "post_mcp_tool_use", "pre_mcp_tool_use":
		return "mcp_tool"
	case "post_read_code", "pre_read_code":
		return "read_code"
	case "post_write_code", "pre_write_code":
		return "write_code"
	case "pre_user_prompt":
		return "user_prompt"
	default:
		return cascadeActionName(input)
	}
}

// cascadeMetadataEvent is the identity every Cascade event carries: its session, and the whole
// payload under raw.cascade. The execution id has no session field in the schema, so it is kept
// at raw.session.execution_id, where it has always been written.
func cascadeMetadataEvent(sessionID string, input map[string]interface{}) *asymptoteobserve.Event {
	event := sessionEvent(sessionID, input)
	event.Raw = map[string]interface{}{"cascade": input}
	if executionID := cascadeExecutionID(input); executionID != "" {
		event.Raw["session"] = map[string]interface{}{"execution_id": executionID}
	}
	return event
}

// cascadeToolEvent is a Cascade tool call: the metadata event with the tool's blocks. Cascade's
// action name and execution id have no tool field in the schema, so they are kept at
// raw.tool.action and raw.tool.execution_id.
func cascadeToolEvent(input map[string]interface{}) *asymptoteobserve.Event {
	event := cascadeMetadataEvent(resolveSessionID(input, platformFlag), input)
	tool := toolEventWithResponse(cascadeToolName(input), cascadeToolInfo(input), nil)
	event.Tool, event.Command, event.File, event.MCP, event.Skill = tool.Tool, tool.Command, tool.File, tool.MCP, tool.Skill
	event.GenAI, event.Content = tool.GenAI, tool.Content
	rawTool := map[string]interface{}{}
	if action := cascadeActionName(input); action != "" {
		rawTool["action"] = action
	}
	if executionID := cascadeExecutionID(input); executionID != "" {
		rawTool["execution_id"] = executionID
	}
	if len(rawTool) > 0 {
		event.Raw["tool"] = rawTool
	}
	return event
}

func emitCascadePostToolObserved(logger *logging.Logger, input map[string]interface{}) {
	event := cascadeToolEvent(input)
	action, message := cascadeEventClassification(cascadeActionName(input), cascadeToolName(input), cascadeToolInfo(input))
	emitEndpointEvent(logger, action, "info", message, input, event)
}

// cascadeEventClassification is the action of a Cascade post hook: the one its hook name states,
// or, for any other, the class its tool's name and arguments get under the --platform table.
func cascadeEventClassification(actionName, toolName string, toolInfo map[string]interface{}) (action, message string) {
	switch actionName {
	case "post_run_command":
		return "command.executed", "Shell command executed"
	case "post_mcp_tool_use":
		return "mcp.tool_invoked", "MCP tool invocation observed"
	case "post_read_code":
		return "file.read", "File read observed"
	case "post_write_code":
		return "file.modified", "File edit observed"
	}
	class := classifyHookTool(hookToolTable(platformFlag), toolName, toolInfo, nil)
	if class.Kind == toolclass.MCP {
		return class.Action, "MCP tool invocation observed"
	}
	return hookToolAction(class), "Tool execution observed"
}

func parseCascadeWriteInput(input map[string]interface{}, logger *logging.Logger) *evaluationParams {
	if cascadeActionName(input) != "post_write_code" {
		return nil
	}
	toolInfo := cascadeToolInfo(input)
	if toolInfo == nil {
		return nil
	}
	filePath := firstToolString(toolInfo, "file_path", "filePath", "path")
	filePath = diff.NormalizePath(filePath)
	if filePath == "" || !config.IsScannableFile(filePath) {
		return nil
	}
	edits, _ := toolInfo["edits"].([]interface{})
	if len(edits) == 0 {
		logger.Debug("No Cascade edits in input, skipping", "file_path", filePath)
		return nil
	}
	diffStr := diff.FromCursorEdits(filePath, edits)
	if diffStr == "" {
		logger.Debug("Could not construct diff from Cascade edits, skipping", "file_path", filePath)
		return nil
	}
	return &evaluationParams{
		sessionID: resolveSessionID(input, platformFlag),
		toolName:  cascadeToolName(input),
		filePath:  filePath,
		diffStr:   diffStr,
		extra:     cascadeMetadataEvent(resolveSessionID(input, platformFlag), input),
	}
}
