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
