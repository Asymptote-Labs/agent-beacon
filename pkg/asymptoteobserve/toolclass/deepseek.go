package toolclass

import (
	"strconv"
	"strings"
)

// deepSeekTools is DeepSeek Harness's tool catalog: every tool name it ships, by what the tool does.
// The catalog is exhaustive rather than a subset because a name missing from it would be left to
// substring rules that misread it -- `read_mcp_resource` and `session_event_read` contain "read",
// `schedule_create` contains "create" -- so a known tool with no file or command meaning is
// entered as Tool. The hook adapter and the session collector both classify by it.
var deepSeekTools = map[string]Kind{
	"read":       FileRead,
	"read_image": FileRead,
	"glob":       FileRead,
	"grep":       FileRead,

	// `write` writes a whole file. `str_replace_editor` is one name over four operations, chosen
	// by its `command` argument (deepSeekEditorKinds); without one it is filed as the create its
	// catalog entry describes.
	"write":              FileCreated,
	"edit":               FileModified,
	"str_replace_editor": FileCreated,

	// terminal_send writes a command line into a persistent terminal; the other terminal and job
	// tools open, read, list and stop what it started.
	"bash":          Command,
	"pwsh":          Command,
	"terminal_send": Command,

	"terminal_open":   Tool,
	"terminal_read":   Tool,
	"terminal_list":   Tool,
	"terminal_close":  Tool,
	"terminal_signal": Tool,
	"job_output":      Tool,
	"job_list":        Tool,
	"job_kill":        Tool,

	"run_code":                    Tool,
	"ask_user_question":           Tool,
	"exit_plan_mode":              Tool,
	"present":                     Tool,
	"plugin_manager":              Tool,
	"lsp":                         Tool,
	"ralph":                       Tool,
	"skill":                       Tool,
	"workflow":                    Tool,
	"todo_write":                  Tool,
	"web_fetch":                   Tool,
	"web_search":                  Tool,
	"create_goal":                 Tool,
	"get_goal":                    Tool,
	"update_goal":                 Tool,
	"schedule_create":             Tool,
	"schedule_delete":             Tool,
	"schedule_list":               Tool,
	"subagent":                    Tool,
	"list_subagent_models":        Tool,
	"spawn_teammate":              Tool,
	"wait_agent":                  Tool,
	"interrupt_agent":             Tool,
	"list_agents":                 Tool,
	"send_message":                Tool,
	"team_task_create":            Tool,
	"team_task_get":               Tool,
	"team_task_list":              Tool,
	"team_task_update":            Tool,
	"session_search":              Tool,
	"session_trace":               Tool,
	"session_event_read":          Tool,
	"session_event_search":        Tool,
	"session_event_trace":         Tool,
	"cordis_inspect_list":         Tool,
	"cordis_inspect_query":        Tool,
	"stagehand_act":               Tool,
	"stagehand_extract":           Tool,
	"stagehand_navigate":          Tool,
	"stagehand_observe":           Tool,
	"stagehand_screenshot":        Tool,
	"stagehand_tabs":              Tool,
	"list_mcp_resources":          Tool,
	"list_mcp_resource_templates": Tool,
	"read_mcp_resource":           Tool,
}

// deepSeekEditorKinds are the operations `str_replace_editor` selects with its `command` argument.
// The argument is read only for that tool: `command` is the command line on bash, and reading it
// elsewhere would file a shell string as an editor operation.
var deepSeekEditorKinds = map[string]Kind{
	"view":        FileRead,
	"create":      FileCreated,
	"str_replace": FileModified,
	"insert":      FileModified,
}

// DeepSeekToolKind is what DeepSeek Harness's catalog says a call did, after its own arguments are
// taken into account, and whether the catalog knows the tool at all.
func DeepSeekToolKind(toolName string, args map[string]any) (Kind, bool) {
	lower := strings.ToLower(strings.TrimSpace(toolName))
	kind, known := deepSeekTools[lower]
	if !known {
		return None, false
	}
	if lower == "str_replace_editor" {
		command, _ := args["command"].(string)
		if editor, ok := deepSeekEditorKinds[strings.ToLower(strings.TrimSpace(command))]; ok {
			kind = editor
		}
	}
	return kind, true
}

func deepSeekEvidence(c Call) Kind {
	kind, _ := DeepSeekToolKind(c.Name, c.Args)
	return kind
}

// deepSeekExitCodeMarker is how DeepSeek Harness appends a command's exit status to its output.
const deepSeekExitCodeMarker = "[exit code:"

// DeepSeekExitCode reads the exit status DeepSeek Harness appended to a command's output, the last
// `[exit code: N]` in it. ok is false when there is none, which is not the same as exiting 0.
func DeepSeekExitCode(output string) (code int, ok bool) {
	index := strings.LastIndex(output, deepSeekExitCodeMarker)
	if index < 0 {
		return 0, false
	}
	rest := output[index+len(deepSeekExitCodeMarker):]
	end := strings.Index(rest, "]")
	if end < 0 {
		return 0, false
	}
	code, err := strconv.Atoi(strings.TrimSpace(rest[:end]))
	if err != nil {
		return 0, false
	}
	return code, true
}
