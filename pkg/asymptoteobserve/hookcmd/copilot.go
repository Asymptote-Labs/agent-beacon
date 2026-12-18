package hookcmd

// CopilotEvents maps each Beacon GitHub Copilot CLI hook subcommand to the Copilot hook events
// that invoke it, shared by the installer (user and managed policy hooks) and the runtime dedupe
// guard in beacon-hooks.
var CopilotEvents = map[string][]string{
	"session-start":  {"SessionStart"},
	"session-end":    {"SessionEnd"},
	"prompt-submit":  {"UserPromptSubmit"},
	"pre-tool":       {"PreToolUse"},
	"post-tool":      {"PostToolUse", "PostToolUseFailure"},
	"subagent-start": {"SubagentStart"},
	"subagent-stop":  {"SubagentStop"},
	"stop":           {"Stop"},
}
