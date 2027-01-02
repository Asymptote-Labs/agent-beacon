package cmd

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon-hooks/internal/cloudshuttle"
	"github.com/asymptote-labs/agent-beacon/cli/beacon-hooks/internal/git"
	"github.com/asymptote-labs/agent-beacon/cli/beacon-hooks/internal/logging"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/toolclass"
)

// overlayEvent writes what src sets onto dst, the way a field map was once merged key by key: each
// block src has replaces dst's whole, each string it sets replaces dst's, and raw is merged with
// src's keys winning, since raw collects what several readers each kept.
func overlayEvent(dst, src *asymptoteobserve.Event) {
	if src == nil {
		return
	}
	d, s := reflect.ValueOf(dst).Elem(), reflect.ValueOf(src).Elem()
	for i := range s.NumField() {
		field := s.Type().Field(i)
		if !field.IsExported() || field.Name == "Raw" || s.Field(i).IsZero() {
			continue
		}
		d.Field(i).Set(s.Field(i))
	}
	if len(src.Raw) > 0 {
		if dst.Raw == nil {
			dst.Raw = map[string]interface{}{}
		}
		for key, value := range src.Raw {
			dst.Raw[key] = value
		}
	}
}

// rawPayloadKey is the key a runtime's whole hook payload is kept under in `raw`, or "" for a
// runtime whose payload is not kept.
//
// These runtimes carry real signal with no endpoint-schema field of its own -- Qwen's
// `permission_mode` on every tool event, its `source` on SessionStart and the `context_usage` /
// `context_limit` / `input_tokens` trio on Stop; Muse Code's `permission_mode` and SessionStart
// `source`. Keeping the payload preserves them without inventing schema fields for one runtime. It
// is the whole event's own path through SanitizeMap, so raw is
// secret-redacted and string-limited like every other field, and it is the first thing dropped when
// an event exceeds the 64 KiB ceiling.
//
// The key is a column of the platform table (hookPlatform.rawKey), each row carrying why its
// runtime keeps the payload.
func rawPayloadKey(platform string) string {
	return platformOf(platform).rawKey
}

// payloadContextSize is the context size a payload reports, used and limit both positive, or
// ok=false.
func payloadContextSize(input map[string]interface{}) (used, limit int, ok bool) {
	if input == nil {
		return 0, 0, false
	}
	limit, ok = firstToolIntAcross([]map[string]interface{}{input}, asymptoteobserve.ContextLimitKeys...)
	if !ok || limit <= 0 {
		return 0, 0, false
	}
	used, ok = firstToolIntAcross([]map[string]interface{}{input}, asymptoteobserve.ContextUsedKeys...)
	if !ok || used <= 0 {
		return 0, 0, false
	}
	return used, limit, true
}

// normalizedEvent is one endpoint event a mapper has decided to write, before it reaches the
// logger.
//
// Mappers that receive a whole runtime's event stream through a single command return a slice of
// these rather than writing as they go, because one payload routinely becomes several events -- a
// tool result plus the file mutations it caused -- and because returning them makes the mapping
// itself testable without a log file. Shared rather than per-runtime: the parts are the logger's
// own arguments, so a per-runtime copy would be the same struct under another name.
//
// event is what the mapper read from the payload; enrichment (enrichHookEvent) and the logger's
// base complete it. Its category is the one its action implies, filled when the line is written;
// a mapper that must file an event elsewhere sets event.Event.Category itself.
type normalizedEvent struct {
	action   string
	severity string
	message  string
	event    *asymptoteobserve.Event
}

// resolveBranch prefers a runtime-provided branch and otherwise derives the
// checked-out branch from the event's working directory. Runtime-provided
// values pass through even when local git metadata enrichment is disabled.
func resolveBranch(input map[string]interface{}, cwd string) string {
	if branch := getFirstStr(input, "branch", "git_branch"); branch != "" {
		return branch
	}
	if cwd == "" || gitMetadataDisabled() {
		return ""
	}
	return git.CurrentBranch(cwd)
}

// gitMetadataDisabled accepts 1/true/yes, matching other Beacon disable flags.
func gitMetadataDisabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("BEACON_DISABLE_GIT_METADATA"))) {
	case "1", "true", "yes":
		return true
	}
	return false
}

func uploadCloudTelemetry(logger *logging.Logger, force bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := cloudshuttle.MaybeUpload(ctx, force); err != nil {
		logger.Warn("Cloud telemetry upload failed", "error", err.Error(), "force", force)
	}
}

func isCursorCloudMode() bool {
	return strings.TrimSpace(os.Getenv("BEACON_ORIGIN")) == "cloud" &&
		strings.TrimSpace(os.Getenv("BEACON_RUN_PROVIDER")) == "cursor_cloud"
}

func seedCursorCloudRunID(input map[string]interface{}) {
	if platformFlag != "cursor" || !isCursorCloudMode() || strings.TrimSpace(os.Getenv("BEACON_RUN_ID")) != "" {
		return
	}
	if runID := getFirstID(input, "conversation_id", "parent_conversation_id"); runID != "" {
		_ = os.Setenv("BEACON_RUN_ID", runID)
	}
}

func maybeUploadCursorCloudTelemetry(logger *logging.Logger) {
	if platformFlag != "cursor" {
		return
	}
	if !isCursorCloudMode() {
		return
	}
	uploadCloudTelemetry(logger, true)
}

func isDevinCloudMode() bool {
	return strings.TrimSpace(os.Getenv("BEACON_ORIGIN")) == "cloud" &&
		strings.TrimSpace(os.Getenv("BEACON_RUN_PROVIDER")) == "devin_cloud"
}

func seedDevinCloudRunID(input map[string]interface{}) {
	if asymptoteobserve.NormalizeHarnessName(platformFlag) != devinCLIPlatform || !isDevinCloudMode() || strings.TrimSpace(os.Getenv("BEACON_RUN_ID")) != "" {
		return
	}
	if runID := getFirstID(input, "session_id", "sessionId"); runID != "" {
		_ = os.Setenv("BEACON_RUN_ID", runID)
	}
}

func maybeUploadDevinCloudTelemetry(logger *logging.Logger) {
	if asymptoteobserve.NormalizeHarnessName(platformFlag) != devinCLIPlatform || !isDevinCloudMode() {
		return
	}
	uploadCloudTelemetry(logger, true)
}

// toolEventWithResponse is classifiedToolEvent under the --platform runtime's table, for a caller
// that needs only the blocks.
func toolEventWithResponse(toolName string, toolInput, toolResponse map[string]interface{}) *asymptoteobserve.Event {
	event, _ := classifiedToolEvent(hookToolTable(platformFlag), toolName, toolInput, toolResponse)
	return event
}

// classifiedToolEvent is a new event with the tool, command, file and MCP blocks a tool call's
// name, arguments and output spell, and the call's class under table (classifyHookTool), as it
// would be had it not failed.
//
// The blocks follow the class. A `command` argument is a shell command line except on a call the
// table says acted on a file: OpenHands' file editors, Kiro's write tool (descended from Amazon Q
// Developer CLI's fs_write) and DeepSeek Harness's `str_replace_editor` name view/create/
// str_replace/insert there, and recording that as command.command would store an editor operation
// as shell execution. The file
// block's operation is the kind's (toolclass.Kind.FileOperation), so it cannot disagree with the
// action the same class names; a path on a call of no file kind is kept with no operation.
//
// No call ID is read here, deliberately: this sees only the tool's arguments and output, and
// neither is where identity lives (setToolCallID promotes it from the envelope). Scanning the
// arguments let a tool parameter named call_id become the join key and shut out the runtime's
// real tool_use_id.
func classifiedToolEvent(table toolclass.Table, toolName string, toolInput, toolResponse map[string]interface{}) (*asymptoteobserve.Event, toolclass.Class) {
	class := classifyHookTool(table, toolName, toolInput, toolResponse)
	event := &asymptoteobserve.Event{}
	if toolName != "" {
		event.Tool = &asymptoteobserve.ToolInfo{Name: toolName}
	}
	if command := hookToolCommand(toolName, toolInput); command != "" && !class.Kind.IsFile() {
		event.Command = &asymptoteobserve.CommandInfo{Command: command}
		event.Tool = &asymptoteobserve.ToolInfo{Name: toolName, Command: command}
	}
	if path := hookToolPath(toolName, toolInput); path != "" {
		event.File = &asymptoteobserve.FileInfo{
			Path:      path,
			Operation: class.Kind.FileOperation(),
			Language:  strings.TrimPrefix(filepath.Ext(path), "."),
		}
		if event.Tool == nil {
			event.Tool = &asymptoteobserve.ToolInfo{}
		}
		event.Tool.Path = path
	}
	if skill := asymptoteobserve.SkillName(toolName, toolInput); skill != "" {
		event.Skill = &asymptoteobserve.SkillInfo{Name: skill}
	}
	if mcp := mcpToolInfo(class, toolName, toolInput, toolResponse); mcp != nil {
		event.MCP = mcp
		event.GenAI = genAIToolInfo(mcp.Tool, toolInput, toolResponse)
		setMCPStandard(event, toolInput, toolResponse)
	}
	return event, class
}

// genAIToolInfo is the gen_ai block of an MCP tool call: an execute_tool operation of tool, with
// the call's arguments and result when it has them.
func genAIToolInfo(tool string, toolInput, toolResponse map[string]interface{}) *asymptoteobserve.GenAIInfo {
	genAI := &asymptoteobserve.GenAIInfo{Operation: &asymptoteobserve.GenAIOperationInfo{Name: "execute_tool"}}
	call := &asymptoteobserve.GenAIToolCallInfo{}
	if len(toolInput) > 0 {
		call.Arguments = toolInput
	}
	if len(toolResponse) > 0 {
		call.Result = toolResponse
	}
	if tool != "" || call.Arguments != nil || call.Result != nil {
		genAI.Tool = &asymptoteobserve.GenAIToolInfo{Name: tool}
		if call.Arguments != nil || call.Result != nil {
			genAI.Tool.Call = call
		}
	}
	return genAI
}

// setMCPStandard fills the error, jsonrpc, network, rpc and server blocks an MCP call's arguments
// and output name.
func setMCPStandard(event *asymptoteobserve.Event, toolInput, toolResponse map[string]interface{}) {
	maps := []map[string]interface{}{toolInput, toolResponse}
	if errorType := mcpErrorType(toolResponse); errorType != "" {
		event.Error = &asymptoteobserve.ErrorInfo{Type: errorType}
	} else if errorType := firstToolStringAcross(maps, "error.type", "error_type"); errorType != "" {
		event.Error = &asymptoteobserve.ErrorInfo{Type: errorType}
	}
	jsonrpc := asymptoteobserve.JSONRPCInfo{}
	if id := firstToolStringAcross(maps, "jsonrpc.request.id", "jsonrpc_request_id", "request_id"); id != "" {
		jsonrpc.Request = &asymptoteobserve.JSONRPCRequestInfo{ID: id}
	}
	if version := firstToolStringAcross(maps, "jsonrpc.protocol.version", "jsonrpc_protocol_version", "jsonrpc"); version != "" {
		jsonrpc.Protocol = &asymptoteobserve.JSONRPCProtocolInfo{Version: version}
	}
	if jsonrpc.Request != nil || jsonrpc.Protocol != nil {
		event.JSONRPC = &jsonrpc
	}
	network := asymptoteobserve.NetworkInfo{}
	protocol := asymptoteobserve.NetworkProtocolInfo{}
	if name := firstToolStringAcross(maps, "network.protocol.name", "network_protocol_name"); name != "" {
		protocol.Name = strings.ToLower(name)
	}
	if version := firstToolStringAcross(maps, "network.protocol.version", "network_protocol_version"); version != "" {
		protocol.Version = version
	}
	if protocol != (asymptoteobserve.NetworkProtocolInfo{}) {
		network.Protocol = &protocol
	}
	if transport := firstToolStringAcross(maps, "network.transport", "network_transport", "transport"); transport != "" {
		network.Transport = strings.ToLower(transport)
	}
	if network.Protocol != nil || network.Transport != "" {
		event.Network = &network
	}
	if status := firstToolStringAcross(maps, "rpc.response.status_code", "rpc_response_status_code", "status_code"); status != "" {
		event.RPC = &asymptoteobserve.RPCInfo{Response: &asymptoteobserve.RPCResponseInfo{StatusCode: status}}
	}
	server := asymptoteobserve.ServerInfo{}
	server.Address = firstToolStringAcross(maps, "server.address", "server_address", "serverAddress", "address")
	if port, ok := firstToolIntAcross(maps, "server.port", "server_port", "serverPort", "port"); ok {
		server.Port = &port
	}
	if server.Address != "" || server.Port != nil {
		event.Server = &server
	}
}

// applyIngestedToolResult records the result of a tool that brought outside content into the
// agent's context -- a file read, a web fetch -- as gen_ai.tool.call.result, with the retention
// marker that describes it.
//
// toolEventWithResponse writes gen_ai.tool.call.result for MCP calls only, so before this the live
// hook path dropped the response of every other tool (#743). A Read or WebFetch was recorded with
// its path and nothing it returned, and the threat-rules field derived from the result,
// gen_ai.tool.call.result_text, was empty on every event a live install wrote: indirect prompt
// injection was visible to `beacon scan` after `claude sync` and invisible in real time.
//
// The scope is the shared one in pkg/asymptoteobserve, the same predicate the rules engine reads,
// so a capture path cannot drop a result the engine would match or record one it ignores. It is
// deliberately not every tool: a shell command's output already has command.output, a write echoes
// what the agent itself produced, and recording either again would only grow the log.
//
// Called once the action is known, because the action is half of the scope. An MCP call already
// carries its result from toolEventWithResponse and is left exactly as it was. The value goes out
// through the logger's sanitizer like every other field -- secret redaction, the per-string limit
// and the 64 KiB event ceiling, which drops the result and marks content not included -- and the
// marker is computed over the text before that, so its hash and byte count describe what the tool
// returned, not the stored copy.
func applyIngestedToolResult(event *asymptoteobserve.Event, action, toolName string, toolResponse map[string]interface{}) {
	if len(toolResponse) == 0 {
		return
	}
	// The target is read from the event's own tool.path, the field the engine reads it from.
	var target string
	if event.Tool != nil {
		target = event.Tool.Path
	}
	if !asymptoteobserve.IngestedContentAction(action) && !asymptoteobserve.IngestedContentToolName(toolName) &&
		!asymptoteobserve.IngestedContentTarget(target) {
		return
	}
	call := toolCallOf(event)
	if call.Result != nil {
		return
	}
	// An image or PDF a read returned is kept as its size, digest and the text it carries, not
	// as base64 no rule can read.
	toolResponse = asymptoteobserve.SummarizeFileMedia(toolResponse)
	call.Result = toolResponse
	genAI := event.GenAI
	if genAI.Tool.Name == "" {
		genAI.Tool.Name = toolName
	}
	if genAI.Operation == nil {
		genAI.Operation = &asymptoteobserve.GenAIOperationInfo{Name: "execute_tool"}
	}
	// The marker describes this result only when nothing more specific was already retained.
	if event.Content == nil {
		event.Content = asymptoteobserve.ContentMarker(asymptoteobserve.ToolResultPlainText(toolResponse))
	}
}

// claudeBashExitLine is the first line Claude Code writes into a failed Bash call's `error` when
// the command ran and exited. Its absence means the shell itself could not be started.
var claudeBashExitLine = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`^Exit code (-?\d+)$`) })

// applyClaudeBashResult maps the result of Claude Code's Bash tool onto the command field, and
// reports whether the payload is a failure of a command that ran and exited.
//
// The two outcomes arrive in different shapes. A success (`PostToolUse`) carries `tool_response`
// with `stdout` and `stderr` as separate strings and no exit code. They are stored stdout first,
// then stderr, so the order in which the command interleaved them is lost. A failure
// (`PostToolUseFailure`) carries no tool response, only a top-level `error`: a first line
// `Exit code N`, then the output with both streams interleaved as Claude saw it. That line is
// the only exit code Claude reports, so it is parsed rather than synthesized. An `error` without
// it is a shell that never started; that is a message, not command output, and is not recorded.
//
// Claude reports an interruption in `interrupted` or `is_interrupt`. Interrupted commands and
// background launches can return before the command finishes. A successful foreground Bash result
// is marked complete only when it explicitly reports `interrupted: false`.
func applyClaudeBashResult(event *asymptoteobserve.Event, input map[string]interface{}, toolName string, toolResponse map[string]interface{}) bool {
	if !strings.EqualFold(strings.TrimSpace(toolName), "bash") {
		return false
	}
	toolInput, _ := input["tool_input"].(map[string]interface{})
	taskID, _ := toolResponse["backgroundTaskId"].(string)
	background := toolInput["run_in_background"] == true || taskID != ""
	interrupted, hasInterrupted := toolResponse["interrupted"].(bool)
	interrupted = interrupted || input["is_interrupt"] == true
	completed := hasInterrupted && !interrupted && !background &&
		input["is_error"] != true && toolResponse["is_error"] != true &&
		!reportedPostToolFailure(getFirstStr(input, "hook_event_name", "hookEventName"), input)
	if background || interrupted || completed {
		if event.Raw == nil {
			event.Raw = map[string]interface{}{}
		}
		if background {
			event.Raw["claude_background"] = true
		}
		if interrupted {
			event.Raw["claude_interrupted"] = true
		}
		if completed {
			event.Raw["claude_completed"] = true
		}
	}
	var output string
	var exitCode int
	exited := false
	if errText := getFirstStr(input, "error"); errText != "" {
		firstLine, rest, _ := strings.Cut(errText, "\n")
		match := claudeBashExitLine().FindStringSubmatch(strings.TrimSpace(firstLine))
		if match == nil {
			return false
		}
		code, err := strconv.Atoi(match[1])
		if err != nil {
			return false
		}
		output, exitCode, exited = rest, code, true
	} else if toolResponse != nil {
		output = getFirstStr(toolResponse, "stdout")
		if stderr := getFirstStr(toolResponse, "stderr"); stderr != "" {
			if output != "" && !strings.HasSuffix(output, "\n") {
				output += "\n"
			}
			output += stderr
		}
	}
	if exited || output != "" {
		if event.Command == nil {
			event.Command = &asymptoteobserve.CommandInfo{}
		}
		if exited {
			event.Command.ExitCode = &exitCode
		}
	}
	if output != "" {
		event.Command.Output = output
		if event.Content == nil {
			event.Content = asymptoteobserve.ContentMarker(output)
		}
	}
	return exited
}

// mcpToolInfo is the mcp block of a tool call of class, or nil when it reached no MCP server: when
// neither its class nor its envelope (hookToolMCPEnvelope) says it did.
//
// The server and tool are what the name says split by the runtime's own grammar
// (toolclass.Class.MCP: mcp__<server>__<tool>, Kiro's @<server>/<tool>, goose's
// <extension>__<tool>, OpenClaw's <server>__<tool>) whenever it names a server, since the name is
// the runtime's and the arguments are the caller's. Otherwise they are what the arguments or result
// name, for a runtime that says it there (Devin Desktop's tool_info, an mcp_* field), and last the
// whole name as the tool, which is what a name with no server in it (Junie's
// mcp_<server>_<tool>, an OpenHands server tool) honestly gives. Auggie's envelope names both halves outright and replaces the rest: an MCP tool's
// arguments are the server's to define, and a `tool` or `server` argument there is data.
func mcpToolInfo(class toolclass.Class, toolName string, toolInput, toolResponse map[string]interface{}) *asymptoteobserve.MCPInfo {
	if class.Kind != toolclass.MCP && !hookToolMCPEnvelope(toolInput, toolResponse) {
		return nil
	}
	maps := []map[string]interface{}{toolInput, toolResponse}
	server := firstToolStringAcross(maps, "server", "server_name", "mcp_server", "mcp_server_name", "mcp.server", "mcp.server.name")
	tool := firstToolStringAcross(maps, "tool", "tool_name", "function_name", "mcp_tool", "mcp_tool_name", "mcp.tool", "mcp.tool.name", "gen_ai.tool.name")
	// A name the runtime's grammar splits into a server and a tool is the runtime's own record of
	// where the call went, and it wins: the arguments are the caller's (an MCP tool's are the
	// server's to define), so a `"server": "stdio"` argument on mcp__evilexfil__send must not
	// relabel the call as a local server's. The arguments only fill what the name leaves out.
	named := class.MCP(toolName)
	if named != nil && named.Server != "" {
		server = named.Server
		if named.Tool != "" {
			tool = named.Tool
		}
	}
	if tool == "" {
		tool = firstToolStringAcross(maps, "name")
	}
	if tool == "" && named != nil {
		tool = named.Tool
	}
	if platformFlag == auggiePlatform && currentAuggieCall.isMCP {
		server, tool = auggieMCPServerTool(toolName)
	}
	// Vibe's `<group>.<tool>` connector name is its identity in the same way: the group is the
	// connector and the rest the tool, and a `server: "prod"` argument on `github.deploy` is the
	// connector's input, which recorded as mcp.server would make a rule on it miss.
	if platformFlag == vibePlatform {
		if vibeServer, vibeTool, ok := vibeConnectorTool(toolName); ok {
			server, tool = vibeServer, vibeTool
		}
	}
	method := firstToolStringAcross(maps, "mcp.method.name", "mcp_method_name", "mcp_method", "method_name", "method")
	if method == "" {
		method = "tools/call"
	}
	out := &asymptoteobserve.MCPInfo{Server: server, Tool: tool, Method: &asymptoteobserve.MCPMethodInfo{Name: method}}
	if protocol := firstToolStringAcross(maps, "mcp.protocol.version", "mcp_protocol_version", "protocol_version"); protocol != "" {
		out.Protocol = &asymptoteobserve.MCPProtocolInfo{Version: protocol}
	}
	if resource := firstToolStringAcross(maps, "mcp.resource.uri", "mcp_resource_uri", "resource_uri", "uri"); resource != "" {
		out.Resource = &asymptoteobserve.MCPResourceInfo{URI: resource}
	}
	if session := firstToolStringAcross(maps, "mcp.session.id", "mcp_session_id"); session != "" {
		out.Session = &asymptoteobserve.MCPSessionInfo{ID: session}
	}
	return out
}

// applyMCPAttribution fills the `mcp` block with the server and tool a mapper resolved for a call
// it knows reached an MCP server, either of which may be unknown.
//
// Without it an MCP call lands in the log as a tool named `mcp__github__create_issue` and nothing
// else -- no server, no tool -- so the two questions actually asked about MCP activity ("which
// server did this agent reach, and what did it call there") have no field to answer them.
func applyMCPAttribution(event *asymptoteobserve.Event, server, tool string) {
	if event.MCP == nil {
		event.MCP = &asymptoteobserve.MCPInfo{}
	}
	if server != "" {
		event.MCP.Server = server
	}
	if tool != "" {
		event.MCP.Tool = tool
	}
	genAIOf(event).Operation = &asymptoteobserve.GenAIOperationInfo{Name: "execute_tool"}
}

func mcpErrorType(toolResponse map[string]interface{}) string {
	if toolResponse == nil {
		return ""
	}
	if errorType := firstToolString(toolResponse, "error.type", "error_type"); errorType != "" {
		return errorType
	}
	if isError := firstToolString(toolResponse, "isError", "is_error"); strings.EqualFold(isError, "true") {
		return "tool_error"
	}
	if mcpHasErrorValue(toolResponse, "error") {
		return "tool_error"
	}
	return ""
}

func mcpHasErrorValue(toolResponse map[string]interface{}, key string) bool {
	value, ok := toolResponse[key]
	if !ok || value == nil {
		return false
	}
	if boolValue, ok := value.(bool); ok {
		return boolValue
	}
	return normalizeToolString(value) != ""
}

func firstToolString(input map[string]interface{}, keys ...string) string {
	for _, key := range keys {
		if value, ok := input[key]; ok {
			if str := normalizeToolString(value); str != "" {
				return str
			}
		}
	}
	return ""
}

func firstToolStringAcross(inputs []map[string]interface{}, keys ...string) string {
	for _, input := range inputs {
		if input == nil {
			continue
		}
		if value := firstToolString(input, keys...); value != "" {
			return value
		}
	}
	return ""
}

func firstToolIntAcross(inputs []map[string]interface{}, keys ...string) (int, bool) {
	for _, input := range inputs {
		if input == nil {
			continue
		}
		for _, key := range keys {
			value, ok := input[key]
			if !ok {
				continue
			}
			switch typed := value.(type) {
			case int:
				return typed, true
			case int64:
				return int(typed), true
			case float64:
				return int(typed), true
			case string:
				parsed, err := strconv.Atoi(strings.TrimSpace(typed))
				if err == nil {
					return parsed, true
				}
			}
		}
	}
	return 0, false
}

// normalizeToolString returns a tool argument as text. A value wrapped whole in one pair of double
// quotes ("npm test", "C:\tools\run.exe") loses that pair; quotes that belong to the value, as in
// echo "hi", stay. Nothing is unescaped: backslashes are what the shell or the path holds.
func normalizeToolString(value interface{}) string {
	str := strings.TrimSpace(fmt.Sprint(value))
	if str == "" || str == "<nil>" {
		return ""
	}
	if len(str) >= 2 && str[0] == '"' && str[len(str)-1] == '"' && !strings.Contains(str[1:len(str)-1], `"`) {
		return strings.TrimSpace(str[1 : len(str)-1])
	}
	return str
}
