package cmd

// hookActionFor is the action the post-tool path records for a finished call of the --platform
// runtime that did not fail: its class under the runtime's table, as emitPostToolObserved decides it.
func hookActionFor(toolName string, toolInput, toolResponse map[string]interface{}) string {
	return hookToolAction(classifyHookTool(hookToolTable(platformFlag), toolName, toolInput, toolResponse))
}

// editsOn reports whether platform's table sends a call named toolName down the diff path.
func editsOn(platform, toolName string) bool {
	return writesContent(classifyHookTool(hookToolTable(platform), toolName, nil, nil).Kind)
}
