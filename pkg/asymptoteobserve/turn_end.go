package asymptoteobserve

// PayloadlessTurnEnd reports a completion event that names no tool call and carries no tool,
// command, file, or MCP payload. Claude Code's Stop hook records the end of an agent turn this
// way; it is not a completed tool call.
func PayloadlessTurnEnd(event Event) bool {
	if ToolCallID(&event) != "" || event.Command != nil || event.File != nil || event.MCP != nil {
		return false
	}
	if event.Tool != nil && (event.Tool.Name != "" || event.Tool.Command != "" || event.Tool.Path != "") {
		return false
	}
	return true
}
