package cmd

import (
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	hookdiff "github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/diff"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/toolclass"
)

// hookToolTable is the toolclass table platform's tool calls are classified by (hookPlatform.tools):
// the same table each runtime's session collector reads, so a tool call is one action whichever
// path recorded it. A runtime with none of its own (Codex, Devin Desktop, the Pi family) is
// classified by toolclass.Generic.
func hookToolTable(platform string) toolclass.Table {
	return platformOf(platform).tools
}

// hookToolAction is the action a hook records a finished call of class as. It is the class's own
// action except for a call no rule of its runtime's table classified, which the hook path has
// always recorded as tool.invoked where the session collectors write tool.completed; the readers
// fold the two (dualPhaseAction), and respelling it waits on the report-once fold that reads it.
func hookToolAction(class toolclass.Class) string {
	if class.Kind == toolclass.Tool && !class.Failed {
		return "tool.invoked"
	}
	return class.Action
}

// writesContent reports whether a call of kind leaves content to diff: a file it created or
// modified. A deletion, a rename and a copy change a file but write no content of their own.
func writesContent(kind toolclass.Kind) bool {
	return kind == toolclass.FileCreated || kind == toolclass.FileModified
}

// toolKindOfAction is the kind whose calls are recorded as action (toolclass.Kind.Action), for a
// runtime whose tool results are classified outside toolclass (the Pi family's
// asymptoteobserve.ClassifyPiToolResult) and whose events still read their message off a class.
// Derived from the kinds themselves, so it cannot disagree with them: a file action names the
// first file kind recorded under it, and an action no kind records is None.
func toolKindOfAction(action string) toolclass.Kind {
	for kind := toolclass.Tool; kind <= toolclass.FileCopied; kind++ {
		if kind.Action() == action {
			return kind
		}
	}
	return toolclass.None
}

// patchSectionKinds are the kinds a section of an apply_patch envelope records (hookdiff.ParsePatch):
// an added file is created, an updated one modified, a deleted one deleted.
var patchSectionKinds = map[string]toolclass.Kind{
	hookdiff.PatchCreate: toolclass.FileCreated,
	hookdiff.PatchModify: toolclass.FileModified,
	hookdiff.PatchDelete: toolclass.FileDeleted,
}

// hookToolCommand is the command line a call's arguments carry, as the command block records it.
func hookToolCommand(toolName string, toolInput map[string]interface{}) string {
	return normalizeToolString(asymptoteobserve.ToolCommandLine(toolName, toolInput))
}

// hookToolPath is the file a call's arguments name, read the way the --platform runtime spells it.
//
// The shared spellings come first, snake_case siblings included (Gemini CLI's and early Qwen's
// `absolute_path`, `notebook_path`, OpenHands' `dir_path`). Kiro puts its read tool's path in an
// `operations` array, goose's read_image names it `source` (which also carries URLs, so it is not
// in the shared list), and Antigravity uses TargetFile or SearchDirectory; each is asked after the
// shared list, because a payload carrying a top-level path has said something more direct.
//
// Auggie's file tools take a path relative to the workspace or under `~/`. Resolved here, in the
// one reader every caller shares, so the policy candidate, the pre-tool event and the post-tool
// event all carry the file Auggie acts on, and a rule written against absolute paths matches before
// the call as well as after it.
func hookToolPath(toolName string, toolInput map[string]interface{}) string {
	path := firstToolString(toolInput, "file_path", "filePath", "path", "Path", "AbsolutePath", "absolute_path", "notebook_path", "DirectoryPath", "dir_path", "SearchPath", "searchPath")
	switch {
	case path != "":
	case platformFlag == kiroPlatform:
		path = kiroToolPath(toolInput)
	case platformFlag == goosePlatform:
		path = gooseToolPath(toolName, toolInput)
	case platformFlag == "antigravity":
		path = asymptoteobserve.AntigravityToolPath(toolInput)
	}
	if path != "" && platformFlag == auggiePlatform {
		path = auggieFieldPath(path)
	}
	return path
}

// hookToolMCPEnvelope reports whether a call says it reached an MCP server outside its name: an
// mcp_* argument or result field, Devin Desktop's server_name/tool_name pair, or Auggie's
// `is_mcp_tool` envelope flag (Auggie names an MCP tool `<tool>_<server>`, with nothing in the name
// to tell). It is the call's evidence for the tables whose runtime marks MCP that way.
func hookToolMCPEnvelope(toolInput, toolResponse map[string]interface{}) bool {
	maps := []map[string]interface{}{toolInput, toolResponse}
	if firstToolStringAcross(maps,
		"mcp_server", "mcp_server_name", "mcp.server", "mcp.server.name",
		"mcp_tool", "mcp_tool_name", "mcp.tool", "mcp.tool.name",
		"mcp.method.name", "mcp_method_name", "mcp_method",
		"mcp.protocol.version", "mcp_protocol_version",
		"mcp.resource.uri", "mcp_resource_uri",
		"mcp.session.id", "mcp_session_id") != "" {
		return true
	}
	if isCascadePlatform(platformFlag) && firstToolStringAcross(maps, "server_name") != "" && firstToolStringAcross(maps, "tool_name") != "" {
		return true
	}
	return platformFlag == auggiePlatform && currentAuggieCall.isMCP
}

// classifyHookTool is the class of a call named toolName under table, from its arguments and
// result, as it would be had it not failed. A caller that knows the call failed takes
// table.Of(class.Kind, true): the failure decides the action, the kind keeps the blocks.
func classifyHookTool(table toolclass.Table, toolName string, toolInput, toolResponse map[string]interface{}) toolclass.Class {
	call := toolclass.Call{
		Name:    toolName,
		Command: hookToolCommand(toolName, toolInput) != "",
		Path:    hookToolPath(toolName, toolInput) != "",
		Args:    toolInput,
		Result:  toolResponse,
	}
	if hookToolMCPEnvelope(toolInput, toolResponse) {
		call.Evidence = toolclass.MCP
	}
	return table.Classify(call)
}

// hookToolKind is the kind of a call of the --platform runtime.
func hookToolKind(toolName string, toolInput, toolResponse map[string]interface{}) toolclass.Kind {
	return classifyHookTool(hookToolTable(platformFlag), toolName, toolInput, toolResponse).Kind
}
