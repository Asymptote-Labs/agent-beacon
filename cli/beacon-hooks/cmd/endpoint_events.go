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

// rawPayloadKeys names the runtimes whose whole hook payload is kept under `raw.<key>`, and the
// key each one uses.
//
// These runtimes carry real signal with no endpoint-schema field of its own -- Qwen's
// `permission_mode` on every tool event, its `source` on SessionStart and the `context_usage` /
// `context_limit` / `input_tokens` trio on Stop; Muse Code's `permission_mode` and SessionStart
// `source`. Keeping the payload preserves them without inventing schema fields for one runtime. It
// is the whole event's own path through SanitizeMap, so raw is
// secret-redacted and string-limited like every other field, and it is the first thing dropped when
// an event exceeds the 64 KiB ceiling.
//
// A table rather than one `if` per runtime. The branches were identical apart from the key, so each
// new runtime copied the same three lines and the only thing distinguishing them was a string --
// which is data, and belongs in one. The Cascade entry is why this is keyed on the --platform value
// rather than derived from it: `devin-desktop` writes under `cascade`, so the key is not always the
// flag.
var rawPayloadKeys = map[string]string{
	"grok":          "grok",
	"hermes":        "hermes",
	"qwen":          "qwen",
	"vscode":        "vscode",
	"muse":          "muse",
	"devin-desktop": "cascade",
	// DeepSeek Harness is here for one tool and the shape of its whole tool surface. `run_code`
	// executes a TypeScript program against the other tools, and the program itself -- the `code`
	// argument -- is the entire content of that call; the endpoint schema has no field for it,
	// because it is neither a shell command line nor a file. Without the payload, the highest-
	// privilege tool dsh ships would be recorded as a bare tool.invoked carrying only its name.
	//
	// It is not only run_code. Non-MCP tool arguments reach no schema field at all on any runtime
	// -- gen_ai.tool.call.arguments is written for MCP calls only -- so on dsh this is also where a
	// glob or grep pattern, a terminal_send `submit` flag and a job id survive. `source` on
	// SessionStart is the ordinary rawPayloadKeys case on top of that.
	//
	// The cost is stated rather than hidden: on a `write` the payload repeats the file content the
	// diff already carries. raw goes through SanitizeMap like every other field and is the first
	// thing dropped when an event exceeds the 64 KiB ceiling, so the duplication is bounded and the
	// diff is what survives. Qwen Code and Muse Code already pay the same cost for the same reason.
	"dsh": "dsh",
	// Kimi Code carries several things with no endpoint-schema field, and two of them are the
	// reason this entry exists rather than being a habit.
	//
	// The first is the approval pair. A PermissionResult's `scope` says whether the operator
	// approved this one call or every call like it for the rest of the session, and `feedback` is
	// the reason they typed when they refused. The approval block has a `decision` and a `reason`
	// and nowhere to put a standing grant, so without the payload the difference between "yes,
	// once" and "yes, and stop asking" is lost -- which is the single most load-bearing fact about
	// any approval row, the same one the Pi family records as approval_mode.
	//
	// The second is tool arguments. gen_ai.tool.call.arguments is written for MCP calls only, so
	// on this runtime the payload is also where a Grep pattern, a Glob pattern, an Agent's prompt,
	// a CronCreate schedule and a Bash `run_in_background` flag survive. `session_title`,
	// `client_type`, `is_steer` on a prompt, `source` and `profile` on SessionStart and `reason`
	// on SessionEnd are the ordinary rawPayloadKeys cases on top of that.
	//
	// The cost is stated rather than hidden: on a Write the payload repeats the file content the
	// diff already carries. raw goes through SanitizeMap like every other field and is the first
	// thing dropped when an event exceeds the 64 KiB ceiling, so the duplication is bounded and
	// the diff is what survives. Qwen Code, Muse Code and DeepSeek Harness already pay the same
	// cost for the same reason.
	"kimi": "kimi",
	// Junie keeps what the endpoint schema has no field for on the payload: `project_path` (the
	// project root, which can differ from `cwd`), `duration_ms` on a tool result, `source` on
	// SessionStart and `reason` on SessionEnd, `stop_hook_active` on Stop, and every tool's
	// arguments, since gen_ai.tool.call.arguments is written for MCP calls only. Bounded the same
	// way as every runtime above: SanitizeMap, and first to go past the 64 KiB ceiling.
	"junie": "junie",
	// Crush's `source` (SessionStart), `reason` (SessionEnd), `trigger` (PostCompact), `error`
	// (PostToolUseFailure, StopFailure) and every tool's arguments have no schema field.
	"crush": "crush",
	// Cortex Code keeps what the endpoint schema has no field for on the payload:
	// `permission_mode`, `source` on SessionStart, `reason` on SessionEnd, `trigger` on PreCompact,
	// `response_metadata` on UserPromptSubmit, a tool result's `status`, and every tool's
	// arguments, since gen_ai.tool.call.arguments is written for MCP calls only -- including the
	// SQL a `sql_execute` call ran, which no endpoint field holds. Bounded the same way as every
	// runtime above: SanitizeMap, and first to go past the 64 KiB ceiling.
	"cortex": "cortex",
	// Auggie keeps what the endpoint schema has no field for on the payload: `workspace_roots`,
	// `is_mcp_tool` and `mcp_metadata`, the content blocks of `tool_result`, `file_changes`, and
	// `agent_stop_cause`. Bounded like every runtime above: SanitizeMap, and first to go past the
	// 64 KiB ceiling.
	auggiePlatform: "auggie",
}

func rawPayloadKey(platform string) string {
	return rawPayloadKeys[platform]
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
// base complete it.
type normalizedEvent struct {
	action   string
	category string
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

// toolEventWithResponse is a new event with the tool, command, file and MCP blocks a tool call's
// name, arguments and output spell.
//
// A `command` argument is a shell command line except where a runtime multiplexes an editor
// operation onto it: OpenHands' file editors, Kiro's write tool (descended from Amazon Q Developer
// CLI's fs_write) and DeepSeek Harness's `str_replace_editor` name view/create/str_replace/insert
// there. Recording that as command.command would store an editor operation as shell execution and
// let the policy seam upgrade tool.invoked to command.executed, so those are guarded by tool name.
//
// The path keys are the shared spellings, snake_case siblings included (Gemini CLI's and early
// Qwen's `absolute_path`, `notebook_path`, OpenHands' `dir_path`). Kiro puts its read tool's path in
// an `operations` array, goose's read_image names it `source` (which also carries URLs, so it is
// not in the shared list), and Antigravity uses TargetFile or SearchDirectory; each is asked after
// the shared list, because a payload carrying a top-level path has said something more direct.
//
// No call ID is read here, deliberately: this sees only the tool's arguments and output, and
// neither is where identity lives (setToolCallID promotes it from the envelope). Scanning the
// arguments let a tool parameter named call_id become the join key and shut out the runtime's
// real tool_use_id.
func toolEventWithResponse(toolName string, toolInput, toolResponse map[string]interface{}) *asymptoteobserve.Event {
	event := &asymptoteobserve.Event{}
	if toolName != "" {
		event.Tool = &asymptoteobserve.ToolInfo{Name: toolName}
	}
	command := normalizeToolString(asymptoteobserve.ToolCommandLine(toolName, toolInput))
	if command != "" &&
		!(platformFlag == openHandsPlatform && openHandsFileEditorTools[strings.ToLower(strings.TrimSpace(toolName))]) &&
		!(platformFlag == kiroPlatform && kiroWriteCommandIsEditorOperation(toolName, toolInput)) &&
		!(platformFlag == dshPlatform && dshEditorCommandIsOperation(toolName, toolInput)) {
		event.Command = &asymptoteobserve.CommandInfo{Command: command}
		event.Tool = &asymptoteobserve.ToolInfo{Name: toolName, Command: command}
	}
	path := firstToolString(toolInput, "file_path", "filePath", "path", "Path", "AbsolutePath", "absolute_path", "notebook_path", "DirectoryPath", "dir_path", "SearchPath", "searchPath")
	if path == "" && platformFlag == kiroPlatform {
		path = kiroToolPath(toolInput)
	}
	if path == "" && platformFlag == goosePlatform {
		path = gooseToolPath(toolName, toolInput)
	}
	if path == "" && platformFlag == "antigravity" {
		path = asymptoteobserve.AntigravityToolPath(toolInput)
	}
	// Auggie's file tools take a path relative to the workspace or under `~/`. Resolved here, in
	// the one builder every caller shares, so the policy candidate, the pre-tool event and the
	// post-tool event all carry the file Auggie acts on, and a rule written against absolute
	// paths matches before the call as well as after it.
	if path != "" && platformFlag == auggiePlatform {
		path = auggieFieldPath(path)
	}
	if path != "" {
		event.File = &asymptoteobserve.FileInfo{
			Path:      path,
			Operation: fileOperation(toolName, toolInput),
			Language:  strings.TrimPrefix(filepath.Ext(path), "."),
		}
		if event.Tool == nil {
			event.Tool = &asymptoteobserve.ToolInfo{}
		}
		event.Tool.Path = path
	}
	if mcp := mcpToolInfo(toolName, toolInput, toolResponse); mcp != nil {
		event.MCP = mcp
		event.GenAI = genAIToolInfo(mcp.Tool, toolInput, toolResponse)
		setMCPStandard(event, toolInput, toolResponse)
	}
	return event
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
		event.Content = retainedContent(asymptoteobserve.ToolResultPlainText(toolResponse))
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
// Claude reports an interrupted command as a success with `interrupted` set, or as a failure with
// `is_interrupt`, and its output is partial either way, so that is recorded beside it.
func applyClaudeBashResult(event *asymptoteobserve.Event, input map[string]interface{}, toolName string, toolResponse map[string]interface{}) bool {
	if !strings.EqualFold(strings.TrimSpace(toolName), "bash") {
		return false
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
			event.Content = retainedContent(output)
		}
	}
	if interrupted, _ := toolResponse["interrupted"].(bool); interrupted || input["is_interrupt"] == true {
		if event.Raw == nil {
			event.Raw = map[string]interface{}{}
		}
		event.Raw["claude_interrupted"] = true
	}
	return exited
}

// mcpToolInfo is the mcp block of a tool call that reached an MCP server, or nil when nothing about
// the call says it did.
func mcpToolInfo(toolName string, toolInput, toolResponse map[string]interface{}) *asymptoteobserve.MCPInfo {
	maps := []map[string]interface{}{toolInput, toolResponse}
	mcpServer := firstToolStringAcross(maps, "mcp_server", "mcp_server_name", "mcp.server", "mcp.server.name")
	mcpTool := firstToolStringAcross(maps, "mcp_tool", "mcp_tool_name", "mcp.tool", "mcp.tool.name")
	mcpMethod := firstToolStringAcross(maps, "mcp.method.name", "mcp_method_name", "mcp_method")
	mcpProtocol := firstToolStringAcross(maps, "mcp.protocol.version", "mcp_protocol_version")
	mcpResource := firstToolStringAcross(maps, "mcp.resource.uri", "mcp_resource_uri")
	mcpSession := firstToolStringAcross(maps, "mcp.session.id", "mcp_session_id")
	hasCascadeServerToolPair := isCascadePlatform(platformFlag) && firstToolStringAcross(maps, "server_name") != "" && firstToolStringAcross(maps, "tool_name") != ""
	// OpenHands calls an MCP tool by whatever name its server gave it, with no prefix and no
	// mcp_* argument, so every signal above misses it and the call would be recorded as an
	// ordinary tool.invoked. Its result says so instead: tool observations are pydantic dumps
	// carrying a `kind` discriminator, and an MCP call returns MCPToolObservation. Keyed on the
	// platform like the Cascade pair above, because `kind` is a key other runtimes use for other
	// things.
	hasOpenHandsMCPObservation := platformFlag == openHandsPlatform && openHandsIsMCPToolCall(toolResponse)
	// Kiro says so in the tool name, which is the easy case -- but it says it with a prefix no
	// generic signal above recognizes: `@postgres/query` contains no "mcp", carries no mcp_*
	// argument, and comes back with whatever the server returned. Keyed on the platform because a
	// leading "@" is Kiro's convention and not a general one.
	hasKiroMCPToolName := platformFlag == kiroPlatform && kiroIsMCPToolName(toolName)
	// goose says so in the tool name too, but only by exclusion. It calls an MCP tool
	// `<extension>__<tool>` with no "mcp" anywhere, no mcp_* argument, and -- since goose populates
	// no tool output at all -- no result to inspect. What identifies the call is that the prefix is
	// not one of goose's built-in extensions. Keyed on the platform because `a__b` is goose's
	// convention and not a general one.
	hasGooseMCPToolName := platformFlag == goosePlatform && gooseIsMCPToolName(toolName)
	// Auggie says so only on the envelope. Its MCP tool name is `<tool>_<server>` with no "mcp" in
	// it, so nothing here could tell; `is_mcp_tool` is read into currentAuggieCall when the payload
	// is read, with the server and tool from the `mcp_metadata` Beacon's hooks opt into.
	hasAuggieMCPCall := platformFlag == auggiePlatform && currentAuggieCall.isMCP
	// Vibe names a provided (connector) tool `<group>.<tool>`, the group being the connector, with no
	// "mcp" anywhere and no mcp_* argument, so every generic signal above misses it. A name that is
	// not one of Vibe's built-ins and carries a dotted group is the connector call (vibeConnectorTool).
	// Keyed on the platform because `a.b` is Vibe's convention and not a general one.
	hasVibeConnectorTool := false
	if platformFlag == vibePlatform {
		_, _, hasVibeConnectorTool = vibeConnectorTool(toolName)
	}

	server := firstToolStringAcross([]map[string]interface{}{toolInput, toolResponse}, "server", "server_name", "mcp_server", "mcp_server_name", "mcp.server", "mcp.server.name")
	tool := firstToolStringAcross([]map[string]interface{}{toolInput, toolResponse}, "tool", "tool_name", "function_name", "mcp_tool", "mcp_tool_name", "mcp.tool", "mcp.tool.name", "gen_ai.tool.name")
	genericToolName := firstToolStringAcross([]map[string]interface{}{toolInput, toolResponse}, "name")
	method := firstToolStringAcross([]map[string]interface{}{toolInput, toolResponse}, "mcp.method.name", "mcp_method_name", "mcp_method", "method_name", "method")
	protocol := firstToolStringAcross([]map[string]interface{}{toolInput, toolResponse}, "mcp.protocol.version", "mcp_protocol_version", "protocol_version")
	resource := firstToolStringAcross([]map[string]interface{}{toolInput, toolResponse}, "mcp.resource.uri", "mcp_resource_uri", "resource_uri", "uri")
	session := firstToolStringAcross([]map[string]interface{}{toolInput, toolResponse}, "mcp.session.id", "mcp_session_id")

	if hasKiroMCPToolName {
		// Read before the shared derivation rather than after, because SplitMCPToolName
		// recognizes only the `mcp:` and `mcp__` spellings and would leave both halves empty for
		// an `@server/tool` name -- recording an MCP call whose server and tool are blank.
		if server == "" || tool == "" {
			derivedServer, derivedTool, _ := kiroMCPServerTool(toolName)
			if server == "" {
				server = derivedServer
			}
			if tool == "" {
				tool = derivedTool
			}
		}
	}
	if hasGooseMCPToolName {
		// Same placement and the same reason as Kiro just above: the shared derivation matches
		// `mcp__` and `mcp:` and would find neither half of `github__create_issue`, recording an
		// MCP call whose server and tool are blank.
		if server == "" || tool == "" {
			derivedServer, derivedTool := gooseMCPServerTool(toolName)
			if server == "" {
				server = derivedServer
			}
			if tool == "" {
				tool = derivedTool
			}
		}
	}
	// Junie's `mcp_<server>_<tool>` has no reversible split; see junieMCPTool. The shared
	// derivation below reads only `mcp__` and `mcp:`, so without this the tool would be blank.
	if platformFlag == juniePlatform && tool == "" {
		tool = junieMCPTool(toolName)
	}
	if hasVibeConnectorTool {
		// The `<group>.<tool>` name is authoritative: the group is the connector (the MCP server) and
		// the rest is the tool. Take both unconditionally and ignore any same-named `server`/`tool`
		// argument, which is the connector's own input data, not its identity -- the same choice the
		// Auggie branch just below makes. Filling only the empty halves would let a connector argument
		// such as `server: "prod"` on `github.deploy` be recorded as mcp.server, so a rule on
		// mcp.server would miss and telemetry would name the wrong server. The shared derivation below
		// recognizes only `mcp__`/`mcp:` and would leave both halves blank.
		server, tool, _ = vibeConnectorTool(toolName)
	}
	if hasAuggieMCPCall {
		// The envelope's answer replaces whatever the call's own arguments named: an MCP tool's
		// arguments are the server's to define, and a `tool` or `server` argument there is data.
		server, tool = auggieMCPServerTool(toolName)
	}
	if derivedServer, derivedTool, ok := asymptoteobserve.SplitMCPToolName(toolName); ok {
		if server == "" {
			server = derivedServer
		}
		if tool == "" {
			tool = derivedTool
		}
	}

	isMCP := mcpServer != "" || mcpTool != "" || mcpMethod != "" || mcpProtocol != "" || mcpResource != "" || mcpSession != "" || hasCascadeServerToolPair || hasOpenHandsMCPObservation || hasKiroMCPToolName || hasGooseMCPToolName || hasAuggieMCPCall || hasVibeConnectorTool || strings.Contains(strings.ToLower(toolName), "mcp")
	if !isMCP {
		return nil
	}
	if tool == "" {
		tool = genericToolName
	}
	if method == "" {
		method = "tools/call"
	}
	out := &asymptoteobserve.MCPInfo{Server: server, Tool: tool, Method: &asymptoteobserve.MCPMethodInfo{Name: method}}
	if protocol != "" {
		out.Protocol = &asymptoteobserve.MCPProtocolInfo{Version: protocol}
	}
	if resource != "" {
		out.Resource = &asymptoteobserve.MCPResourceInfo{URI: resource}
	}
	if session != "" {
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

// fileOperation classifies what a tool did to the file it named.
//
// toolInput is part of the question rather than extra context: a runtime is free to multiplex
// several operations onto one tool name and select between them with an argument, and OpenHands
// does exactly that -- `file_editor` is a read with command="view" and a write with
// command="str_replace". A classifier that only sees the name is wrong on one of those two
// whichever way it answers, so the arguments have to be in reach. Callers with nothing to pass
// give nil.
func fileOperation(toolName string, toolInput map[string]interface{}) string {
	if platformFlag == "qwen" {
		if operation := qwenFileOperation(toolName); operation != "" {
			return operation
		}
	}
	if platformFlag == openHandsPlatform {
		if operation := openHandsFileOperation(toolName, toolInput, nil); operation != "" {
			return operation
		}
	}
	if platformFlag == kiroPlatform {
		if operation := kiroFileOperation(toolName, toolInput, nil); operation != "" {
			return operation
		}
	}
	if platformFlag == goosePlatform {
		if operation := gooseFileOperation(toolName, toolInput); operation != "" {
			return operation
		}
	}
	// Vibe's built-in file tools are a fixed, group-qualified set, so the operation comes from the
	// taxonomy rather than the substring rules below (which would read `file_system.edit` as neither
	// a create nor a modify, and could misread a non-file built-in like `process.write`). Answered
	// here so the shared builder -- hence the policy candidate -- agrees with the telemetry path.
	if platformFlag == vibePlatform {
		if operation := vibeFileOperation(toolName); operation != "" {
			return operation
		}
		if _, known := vibeToolKindFor(toolName); known {
			return ""
		}
	}
	// DeepSeek Harness needs the arguments for the reason this function takes them at all: its
	// `str_replace_editor` is one name over four operations, one of which is a read.
	if platformFlag == dshPlatform {
		if operation := dshFileOperation(toolName, toolInput); operation != "" {
			return operation
		}
		if _, known := dshToolKindFor(toolName); known {
			return ""
		}
	}
	// Cortex Code's known names answer from its table, so `sql_execute` and the other names it does
	// not rename are not left to the substring rules below.
	if platformFlag == cortexPlatform {
		if operation := cortexFileOperation(toolName); operation != "" {
			return operation
		}
		if _, known := cortexToolKindFor(toolName); known {
			return ""
		}
	}
	// Kimi Code needs the arguments for the reason this function takes them at all: its `Write`
	// is a create or a modify depending on a `mode` argument. The known-name short circuit below
	// it is what keeps `CronCreate`, `CronList`, `TaskList` and `TodoList` away from the substring
	// rules, which would answer "create" and "read" for tools that touch no file.
	if platformFlag == kimiPlatform {
		if operation := kimiFileOperation(toolName, toolInput); operation != "" {
			return operation
		}
		if _, known := kimiToolKindFor(toolName); known {
			return ""
		}
	}
	// Junie's known names answer from its table, so `powershell` is not left to the substring
	// rules below, which have no reading of it.
	if platformFlag == juniePlatform {
		if operation := junieFileOperation(toolName); operation != "" {
			return operation
		}
		if _, known := junieToolKindFor(toolName); known {
			return ""
		}
	}
	// Auggie's known names answer from its table, so `web-search`, `view-session` and the other
	// tools that touch no file are not given an operation by the substring rules below. An MCP
	// call has none either, whatever its name says.
	if platformFlag == auggiePlatform {
		if operation := auggieFileOperation(toolName); operation != "" {
			return operation
		}
		if _, known := auggieToolKindFor(toolName); known || currentAuggieCall.isMCP {
			return ""
		}
	}
	if platformFlag == ampPlatform {
		if operation, known := ampFileOperation(toolName); known {
			return operation
		}
	}
	lower := strings.ToLower(toolName)
	switch {
	case strings.Contains(lower, "read") || strings.Contains(lower, "view") || strings.Contains(lower, "list") || strings.Contains(lower, "grep") || strings.Contains(lower, "search"):
		return "read"
	case strings.Contains(lower, "write") || strings.Contains(lower, "create"):
		return "create"
	case strings.Contains(lower, "edit") || strings.Contains(lower, "patch"):
		return "modify"
	default:
		return ""
	}
}

// actionForTool classifies a tool call as an endpoint event action.
//
// toolInput and toolResponse are read for the same reason fileOperation reads the arguments, and
// for one more: on a runtime that does not decorate MCP tool names, the only thing that says a
// call went to an MCP server is the result it came back with. Callers with neither give nil.
func actionForTool(hookEvent, toolName string, toolInput, toolResponse map[string]interface{}) string {
	lower := strings.ToLower(toolName)
	if platformFlag == openHandsPlatform {
		if action := openHandsToolAction(toolName, toolInput, toolResponse); action != "" {
			return action
		}
	}
	if platformFlag == kiroPlatform {
		if action := kiroToolAction(toolName, toolInput, toolResponse); action != "" {
			return action
		}
	}
	if platformFlag == goosePlatform {
		// Asked before the failure checks other runtimes do here, and it needs none of its own:
		// goose reports a failed call as a different event, and emitPostToolObserved has already
		// classified that as tool.failed and returned before reaching this function.
		if action := gooseToolAction(toolName, toolInput); action != "" {
			return action
		}
	}
	if platformFlag == dshPlatform {
		// No failure check of its own, and unlike goose that is not because the failure arrives as
		// a different event -- the DeepSeek Harness bridge sends no failure signal at all. See the
		// note on parseDshEdit.
		if action := dshToolAction(toolName, toolInput); action != "" {
			return action
		}
	}
	if platformFlag == juniePlatform {
		// No failure check: Junie fires PostToolUse only for a call that completed.
		if action := junieToolAction(toolName); action != "" {
			return action
		}
	}
	if platformFlag == cortexPlatform {
		// A failed call has already been recorded as tool.failed by emitPostToolObserved.
		if action := cortexToolAction(toolName); action != "" {
			return action
		}
	}
	if platformFlag == auggiePlatform {
		// No failure check of its own: emitPostToolObserved has already recorded a failed Auggie
		// call, which says so with `tool_is_error`, before reaching this function.
		if action := auggieToolAction(toolName); action != "" {
			return action
		}
	}
	if platformFlag == kimiPlatform {
		// No failure check of its own, and unlike grok and qwen below that is not an omission:
		// Kimi Code reports a failure as a different event, and emitPostToolObserved has already
		// classified that as tool.failed and returned before reaching this function.
		if action := kimiToolAction(toolName, toolInput); action != "" {
			return action
		}
	}
	if platformFlag == "grok" {
		if hookEvent == "post_tool_use_failure" {
			return "tool.failed"
		}
		switch lower {
		case "run_terminal_command":
			return "command.executed"
		case "read_file":
			return "file.read"
		case "search_replace", "write_file":
			return "file.modified"
		}
	}
	if isDevinLikePlatform(platformFlag) {
		switch {
		case strings.HasPrefix(lower, "mcp__"):
			return "mcp.tool_invoked"
		case lower == "exec":
			return "command.executed"
		case lower == "read" || lower == "grep" || lower == "glob" || lower == "find_file_by_name" || lower == "notebook_read":
			return "file.read"
		case lower == "edit" || lower == "write" || lower == "notebook_edit" || lower == "apply_patch":
			return "file.modified"
		}
	}
	if platformFlag == "qwen" {
		// PostToolUseFailure is classified before the tool id, so a failed edit is recorded as a
		// failure rather than as a successful file.modified. Same ordering as grok, for the same
		// reason: the tool name says what was attempted, not whether it worked.
		if hookEvent == "PostToolUseFailure" {
			return "tool.failed"
		}
		if action := qwenToolAction(toolName); action != "" {
			return action
		}
	}
	if platformFlag == "antigravity" {
		if action := asymptoteobserve.AntigravityToolAction(toolName); action != "" {
			return action
		}
	}
	if platformFlag == vibePlatform {
		// Vibe's tool names are group-qualified (file_system.edit, file_system.write_file, and
		// <group>.<tool> for a provided MCP/connector tool), so the generic substring rules below
		// miss them and would hand the policy seam a tool.invoked for a write or an MCP call. Ask
		// the adapter's own taxonomy -- the same one the recorded event uses -- so the policy
		// candidate and the telemetry agree on the action for every built-in and connector name.
		if action := vibeToolAction(toolName); action != "" {
			return action
		}
	}
	switch {
	case strings.Contains(lower, "mcp"):
		return "mcp.tool_invoked"
	case lower == "bash" || strings.Contains(lower, "shell") || strings.Contains(lower, "terminal") || strings.Contains(lower, "command"):
		return "command.executed"
	case strings.Contains(lower, "read"):
		return "file.read"
	case isFileEditTool(platformFlag, toolName) || hookEvent == "afterFileEdit":
		return "file.modified"
	default:
		return "tool.invoked"
	}
}
