package asymptoteobserve

import "strings"

// PiToolResult is one finished tool call of a Pi-family runtime (Pi, Oh My Pi, Prime Agent, omo),
// as both capture paths hold it: the live hook adapter from the extension's tool_result payload,
// and the session collectors from the toolResult message the runtime wrote to its session file.
// The two shapes carry the same keys, which is what lets one classification serve both.
type PiToolResult struct {
	// Name is the tool that ran. For a call routed through one of Oh My Pi's `xd://` tool devices
	// it is the device, resolved by the caller, not the write that carried it.
	Name string
	// Args are the arguments the tool ran with.
	Args map[string]interface{}
	// Details are the details the runtime reported for the call: the device's own for a device
	// call. MCP results carry the server and tool they reached here.
	Details map[string]interface{}
	// Result is the tool_result payload or toolResult message itself. Whether the call failed is
	// read from it, never decided by the caller.
	Result map[string]interface{}
	// FilePath is the filesystem path the caller records in file.path for a read, edit or write,
	// and "" when the target is not a file -- a web URL or one of the runtime's internal
	// resources. Resolving it is the caller's: it depends on the working directory and the
	// runtime's own report of what it read.
	FilePath string
}

// PiToolOutcome is what a Pi-family tool result is recorded as.
type PiToolOutcome struct {
	Action   string
	Category string
	Severity Severity
	// Failed reports whether the runtime said the call failed. A failed call is tool.failed
	// whatever the tool was, and still carries its MCP attribution.
	Failed bool
	// MCP reports whether the call was MCP activity, including a call whose server no field
	// names (Oh My Pi's minted `mcp__<server>_<tool>`).
	MCP bool
	// MCPServer and MCPTool name what the call reached, when the runtime or a reversible name
	// says so.
	MCPServer string
	MCPTool   string
	// MCPResourceURI is the resource a `read mcp://<uri>` call asked for: an MCP resources/read.
	MCPResourceURI string
}

// ClassifyPiToolResult decides what a Pi-family tool result is recorded as. It is the rule the hook
// adapter has always applied, which the session collectors now share so that the two records of one
// call agree on its action and merge:
//
//   - A failed call is tool.failed (severity high), whatever the tool. Failure is the runtime's
//     statement and the most important fact about the call.
//   - bash and Prime Agent's ipython are command.executed when there is a command or cell to
//     record; a command action with no command is not one.
//   - read, edit and write are file.read, file.modified and file.created when the caller resolved
//     a file. A file action with no file would match every file-scoped query and explain none. A
//     `read mcp://<uri>` is an MCP resources/read.
//   - Any other MCP-routed tool is mcp.tool_invoked, the action every capture path uses for MCP.
//   - Everything else -- grep, glob, a tool another extension registered -- is tool.completed. A
//     custom tool's `command` argument means whatever its author decided, so it is not read as a
//     shell command.
func ClassifyPiToolResult(result PiToolResult) PiToolOutcome {
	out := PiToolOutcome{Severity: SeverityInfo, Failed: piToolResultFailed(result.Result)}
	out.MCPResourceURI = PiMCPResourceURI(result.Name, result.Args)
	out.MCPServer, out.MCPTool, out.MCP = PiMCPServerTool(result.Name, result.Details)
	out.MCP = out.MCP || out.MCPResourceURI != "" || IsMCPToolName(result.Name)

	switch {
	case out.Failed:
		out.Action, out.Category, out.Severity = "tool.failed", "tool", SeverityHigh
	case out.MCPResourceURI != "":
		out.Action, out.Category = "mcp.tool_invoked", "mcp"
	default:
		out.Action, out.Category = piToolResultAction(result, out.MCP)
	}
	return out
}

// piToolResultAction is the action of a call that did not fail and is not an MCP resource read;
// mcp says whether the call was MCP-routed.
func piToolResultAction(result PiToolResult, mcp bool) (action, category string) {
	switch strings.ToLower(strings.TrimSpace(result.Name)) {
	case "bash", "ipython":
		if PiToolCommand(result.Name, result.Args) != "" {
			return "command.executed", "command"
		}
		return "tool.completed", "tool"
	case "read":
		return piFileAction("file.read", result.FilePath)
	case "edit":
		return piFileAction("file.modified", result.FilePath)
	case "write":
		return piFileAction("file.created", result.FilePath)
	}
	if mcp {
		return "mcp.tool_invoked", "mcp"
	}
	return "tool.completed", "tool"
}

func piFileAction(action, path string) (string, string) {
	if strings.TrimSpace(path) == "" {
		return "tool.completed", "tool"
	}
	return action, "file"
}

// piToolResultFailed reads whether a tool result failed. Every way the Pi family says so counts:
// the boolean isError (is_error on older files), or a status of error, failed or failure on the
// result or in its details -- Prime Agent's ipython reports a cell that raised by its details'
// status. "aborted" is not a failure: a cell the operator interrupted did not fail.
func piToolResultFailed(result map[string]interface{}) bool {
	if isError, _ := result["isError"].(bool); isError {
		return true
	}
	if isError, _ := result["is_error"].(bool); isError {
		return true
	}
	details, _ := result["details"].(map[string]interface{})
	return piFailureStatus(result["status"]) || piFailureStatus(details["status"])
}

func piFailureStatus(value interface{}) bool {
	status, _ := value.(string)
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "error", "failed", "failure":
		return true
	}
	return false
}

// PiMCPServerTool returns the MCP server and tool a Pi-family call reached, and whether either is
// known.
//
// The runtime's own statement wins: Oh My Pi's MCP results carry `serverName` and `mcpToolName` in
// their details, on failures as well as successes, and those are the server's configured name and
// the tool's own name exactly. Without both, only a name SplitMCPToolName can read is split; Oh My
// Pi's minted names cannot be, so a tool_call or approval that carries nothing else names no server
// and leaves the result, joined by gen_ai.tool.call.id, to say.
func PiMCPServerTool(name string, details map[string]interface{}) (server, tool string, ok bool) {
	server, _ = details["serverName"].(string)
	tool, _ = details["mcpToolName"].(string)
	if server, tool = strings.TrimSpace(server), strings.TrimSpace(tool); server != "" && tool != "" {
		return server, tool, true
	}
	return SplitMCPToolName(name)
}

// PiToolCommand returns the command a Pi-family call executed: bash's `command`, or the code of a
// Prime Agent ipython cell, which runs as literally as a shell command. It is "" for every other
// tool and for a blank argument.
func PiToolCommand(name string, args map[string]interface{}) string {
	var key string
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "bash":
		key = "command"
	case "ipython":
		key = "code"
	default:
		return ""
	}
	command, _ := args[key].(string)
	if strings.TrimSpace(command) == "" {
		return ""
	}
	return command
}

// PiFileOperation is the file.operation of a Pi-family file tool: read reads, write creates, edit
// modifies. Any other tool is "": a custom tool that happens to take a path did not say what it did
// to the file, and inventing an operation for it would answer file-scoped queries it never touched.
func PiFileOperation(name string) string {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "read":
		return "read"
	case "write":
		return "create"
	case "edit":
		return "modify"
	}
	return ""
}

// piMCPResourceScheme is the URI scheme through which Oh My Pi's read tool reads an MCP resource.
const piMCPResourceScheme = "mcp://"

// PiMCPResourceURI returns the resource URI a `read mcp://<uri>` call asks for, or "".
//
// Such a read is an MCP resources/read. The server cannot be named: the runtime picks it by
// matching the URI against every connected server and reports the choice only in a note its read
// tool discards.
func PiMCPResourceURI(name string, args map[string]interface{}) string {
	if !strings.EqualFold(strings.TrimSpace(name), "read") {
		return ""
	}
	target, _ := args["path"].(string)
	if len(target) <= len(piMCPResourceScheme) || !hasFoldPrefix(target, piMCPResourceScheme) {
		return ""
	}
	return target[len(piMCPResourceScheme):]
}
