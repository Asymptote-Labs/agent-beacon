package asymptoteobserve

// ActionMCPToolInvoked is the action of a call to a tool reached over MCP, on every capture path.
const ActionMCPToolInvoked = "mcp.tool_invoked"

// MCPToolCall reads an MCP call out of its tool name, as every capture path that classifies a call
// by name records one: ok when the name says the tool was reached over MCP -- IsMCPToolName, or
// harness's own underscore spelling (SplitUnderscoreMCPToolName) -- with the action such a call is
// recorded under and the mcp block the name states. The block is nil when the name says MCP but
// names no server or tool (Oh My Pi's minted spelling): the event that reports the server names
// it. The gateway, the OTLP exporter and the network proxy each read a model's tool calls by name,
// and read them here, so one call has one action and one mcp block on every path.
func MCPToolCall(harness, name string) (action string, mcp *MCPInfo, ok bool) {
	if server, tool, split := SplitUnderscoreMCPToolName(harness, name); split {
		return ActionMCPToolInvoked, &MCPInfo{Server: server, Tool: tool}, true
	}
	if IsMCPToolName(name) {
		return ActionMCPToolInvoked, nil, true
	}
	return "", nil, false
}

// AnswerMarker is ContentMarker for an agent's answer, measured against the limit its writer keeps
// it to: a chat app's answer (HarnessIsChatApp) is what its event is about and is kept to
// ChatAnswerStringLimit (EventSanitizeOptions.GenAIOutputLimit), every other runtime's to the
// content limit. Truncated has to describe the cut that applied, or an answer stored whole would
// read as cut. Returns nil for empty text.
func AnswerMarker(harness, text string) *ContentInfo {
	if HarnessIsChatApp(harness) {
		return retainedContent(text, ChatAnswerStringLimit)
	}
	return ContentMarker(text)
}
