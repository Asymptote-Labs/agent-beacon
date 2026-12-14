package cmd

import (
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/diff"
)

// devinExecHeaderPrefix is the header Devin CLI prepends to formatted shell exec outputs.
// Only outputs carrying this header are parsed for Devin's trailing "Exit code: N" suffix, so an
// unformatted output whose command happened to print "Exit code: 1" last is never misclassified.
const devinExecHeaderPrefix = "Output from command in shell "

// devinExecExitLine matches the trailing exit-status line Devin CLI appends to exec tool output:
// "Output from command in shell 72a6c4:\n...\n\nExit code: 0". Anchored to the end of the trimmed
// output so an "Exit code:" line in the middle of a command's stdout is never misread as the exit
// status.
var devinExecExitLine = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`(?:\r?\n|^)Exit code:\s*(-?\d+)$`)
})

// devinExecExitCode is the exit code Devin CLI appended to a shell exec output, if the output is
// one: Devin sets success: true even when the command exits non-zero, and reports the exit only in
// this trailing line.
func devinExecExitCode(output string) (int, bool) {
	trimmed := strings.TrimRight(output, " \t\r\n")
	if !strings.HasPrefix(trimmed, devinExecHeaderPrefix) {
		return 0, false
	}
	match := devinExecExitLine().FindStringSubmatch(trimmed)
	if match == nil {
		return 0, false
	}
	code, err := strconv.Atoi(match[1])
	return code, err == nil
}

// devinToolFailed reports whether a Devin PostToolUse tool_response says the tool call itself
// failed (success: false or a non-empty error string). A shell command that ran and exited
// non-zero with success: true still executed, so it stays command.executed with its exit code and
// high severity (applyDevinExecResult) -- matching Devin's session sync (devinsession/mapper.go)
// and Codex (NormalizeCodexToolResult), and keeping command threat rules seeing it.
func devinToolFailed(toolResponse map[string]interface{}) bool {
	if toolResponse == nil {
		return false
	}
	if success, ok := toolResponse["success"].(bool); ok && !success {
		return true
	}
	return getFirstStr(toolResponse, "error") != ""
}

// applyDevinExecResult records Devin CLI's exec result on event: the command's output and the exit
// code Devin appended to it.
//
// Devin sends tool_response as {"success": bool, "output": string, "error": string|null}. Keeping the
// full output in command.output gives rules (and the writer's >4 KB Excerpter) every byte the model
// received.
func applyDevinExecResult(event *asymptoteobserve.Event, toolName string, toolResponse map[string]interface{}) {
	if !strings.EqualFold(strings.TrimSpace(toolName), "exec") || toolResponse == nil {
		return
	}
	output := getFirstStr(toolResponse, "output")
	if output == "" {
		output = getFirstStr(toolResponse, "error")
	}
	if code, ok := devinExecExitCode(output); ok {
		commandOf(event).ExitCode = &code
		if code != 0 {
			event.Severity = asymptoteobserve.SeverityHigh
			if event.Error == nil {
				event.Error = &asymptoteobserve.ErrorInfo{Type: "tool_error"}
			}
		}
	}
	if output != "" {
		commandOf(event).Output = output
		if event.Content == nil {
			event.Content = asymptoteobserve.ContentMarker(output)
		}
	}
}

// devinEditDiff builds the diff of a Devin edit, keeping the surrounding cat -n snippet context
// when tool_response.output carries one and falling back to diff.FromToolResponse otherwise, and
// what the edit event carries beyond the diff: the tool's result as gen_ai.tool.call.result when
// Devin returned a file snippet to the model, so the tool result stays linked to the call.
func devinEditDiff(toolName, filePath string, toolInput, toolResponse map[string]interface{}) (string, *asymptoteobserve.Event) {
	if !strings.EqualFold(toolName, "edit") || toolResponse == nil {
		return diff.FromToolResponse(toolName, toolInput, toolResponse), nil
	}
	output := getFirstStr(toolResponse, "output")
	var extra *asymptoteobserve.Event
	if diff.HasDevinEditSnippet(output) {
		extra = &asymptoteobserve.Event{GenAI: &asymptoteobserve.GenAIInfo{
			Operation: &asymptoteobserve.GenAIOperationInfo{Name: "execute_tool"},
			Tool:      &asymptoteobserve.GenAIToolInfo{Name: toolName, Call: &asymptoteobserve.GenAIToolCallInfo{Result: toolResponse}},
		}}
	}
	if output != "" {
		oldStr := getFirstStr(toolInput, "old_string", "oldString", "old_str")
		newStr := getFirstStr(toolInput, "new_string", "newString", "new_str")
		if d := diff.FromDevinEdit(filePath, oldStr, newStr, output); d != "" {
			return d, extra
		}
	}
	return diff.FromToolResponse(toolName, toolInput, toolResponse), extra
}
