package asymptoteobserve

import "strings"

// mcpToolNamePrefix is the namespace Claude Code, and every runtime that copied its convention,
// gives a tool reached over MCP.
const mcpToolNamePrefix = "mcp__"

// SplitMCPToolName reads the MCP server and tool out of the two tool-name spellings that state
// both reversibly: `mcp__<server>__<tool>` (Claude Code and the runtimes that copied it) and
// `MCP:<tool>` (Cursor), which names a tool and no server. ok reports whether name is one of them.
//
// The prefix is matched case-insensitively and the name is trimmed, as the hook adapter always has.
// The tool is everything after the server's separator, so a tool whose own name contains `__`
// (`mcp__github__issues__create`) keeps it.
//
// Both halves of the `__` spelling must be present. `mcp__<server>_<tool>` is never split: Oh My Pi
// mints that spelling by lowercasing both halves and folding every other character run into `_`,
// so `beacon-managed`'s `beacon_lookup` becomes `mcp__beacon_managed_beacon_lookup`, and no split
// recovers the server -- splitting at the first underscore reported Beacon's own local server
// `beacon`, one the call never reached. Such a name is still MCP activity (IsMCPToolName); the event
// that reports the server names it.
func SplitMCPToolName(name string) (server, tool string, ok bool) {
	trimmed := strings.TrimSpace(name)
	if hasFoldPrefix(trimmed, "mcp:") {
		tool = strings.TrimSpace(trimmed[len("mcp:"):])
		return "", tool, tool != ""
	}
	if !hasFoldPrefix(trimmed, mcpToolNamePrefix) {
		return "", "", false
	}
	server, tool, found := strings.Cut(trimmed[len(mcpToolNamePrefix):], "__")
	if !found || server == "" || tool == "" {
		return "", "", false
	}
	return server, tool, true
}

// IsMCPToolName reports whether a tool name says the tool was reached over MCP, whether or not the
// name can say which server: SplitMCPToolName reads it, or it is in the `mcp__` namespace with
// something after the prefix. That namespace is reserved for MCP tools by the runtimes that use it,
// so a call named in it is MCP activity even when only its result can name the server.
func IsMCPToolName(name string) bool {
	if _, _, ok := SplitMCPToolName(name); ok {
		return true
	}
	trimmed := strings.TrimSpace(name)
	return hasFoldPrefix(trimmed, mcpToolNamePrefix) && len(trimmed) > len(mcpToolNamePrefix)
}

// JoinMCPToolName is the `mcp__<server>__<tool>` name SplitMCPToolName reads back as server and
// tool: the spelling Beacon records for an MCP call whose runtime reported the two halves apart, so
// the call reads the same as one a runtime named that way itself.
func JoinMCPToolName(server, tool string) string {
	return mcpToolNamePrefix + server + "__" + tool
}

// vsCodeGitHubMCPServer is the server prefix VS Code 1.148.0 gives "GitHub MCP Server" after it
// normalizes and truncates the name. It is the one underscore-spelled server whose name is known to
// contain underscores itself, so it is matched whole before the first-separator split.
const vsCodeGitHubMCPServer = "github_mcp_se"

// SplitUnderscoreMCPToolName is SplitMCPToolName for a runtime that names an MCP tool
// `mcp_<server>_<tool>`: Gemini CLI and VS Code Copilot Chat. The shared spellings are read first;
// for any other harness nothing else is.
//
// The model-facing name has no separator distinct from the underscores a server or tool name may
// contain, so the split is at the first underscore after the prefix. VS Code's normalized GitHub
// server is the exception that is known, and is matched whole. Both halves must be non-empty.
func SplitUnderscoreMCPToolName(harness, name string) (server, tool string, ok bool) {
	if server, tool, ok := SplitMCPToolName(name); ok {
		return server, tool, true
	}
	if harness != HarnessGeminiCLI && harness != HarnessVSCodeCopilot {
		return "", "", false
	}
	trimmed := strings.TrimSpace(name)
	if !hasFoldPrefix(trimmed, "mcp_") {
		return "", "", false
	}
	rest := trimmed[len("mcp_"):]
	if harness == HarnessVSCodeCopilot {
		// The known server is the whole prefix: with nothing after it there is no tool, rather than
		// a server "github" whose tool begins "mcp_se_".
		if tool, found := strings.CutPrefix(rest, vsCodeGitHubMCPServer+"_"); found {
			return vsCodeGitHubMCPServer, tool, tool != ""
		}
	}
	server, tool, found := strings.Cut(rest, "_")
	if !found || server == "" || tool == "" {
		return "", "", false
	}
	return server, tool, true
}

// SplitOpenClawMCPToolName is SplitMCPToolName for OpenClaw, which names a tool from an MCP server
// `<safeServerName>__<toolName>`: two segments, with no `mcp` in the name and nothing in the call
// or its result that says where the tool came from. The separator is the only signal, so the
// collector and the hook adapter split on it here, once.
//
// The shared spellings are read first, because OpenClaw's own Codex and Claude harness bridges
// mint `mcp__openclaw__automations` through the same field, and a split at the first separator
// would report its server as `mcp`. A name in that three-segment form that SplitMCPToolName will
// not split (`mcp__server__`) is left unsplit rather than read as server `mcp`.
//
// Both segments must be non-empty, so a built-in with no separator, and a name that merely ends in
// one, are left alone. A built-in whose own name contained `__` would be misread; none does, in
// OpenClaw's factory descriptor list or its tool catalog.
func SplitOpenClawMCPToolName(name string) (server, tool string, ok bool) {
	if server, tool, ok := SplitMCPToolName(name); ok {
		return server, tool, true
	}
	trimmed := strings.TrimSpace(name)
	if hasFoldPrefix(trimmed, mcpToolNamePrefix) && strings.Contains(trimmed[len(mcpToolNamePrefix):], "__") {
		return "", "", false
	}
	server, tool, found := strings.Cut(trimmed, "__")
	if !found || server == "" || tool == "" {
		return "", "", false
	}
	return server, tool, true
}

// hasFoldPrefix reports whether s starts with prefix, ignoring ASCII case.
func hasFoldPrefix(s, prefix string) bool {
	return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}
