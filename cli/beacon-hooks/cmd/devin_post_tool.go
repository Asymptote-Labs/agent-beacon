package cmd

import (
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/asymptote-labs/agent-beacon/cli/beacon-hooks/internal/diff"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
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

// devinToolFailed reports whether a Devin PostToolUse tool_response says the tool call failed.
// Devin reports failures inside tool_response (success: false or a non-empty error string) rather
// than as a separate PostToolUseFailure event.
func devinToolFailed(toolResponse map[string]interface{}) bool {
	if toolResponse == nil {
		return false
	}
	if success, ok := toolResponse["success"].(bool); ok && !success {
		return true
	}
	return getFirstStr(toolResponse, "error") != ""
}

// applyDevinExecResult maps Devin CLI's exec PostToolUse tool_response onto the command field and
// reports whether the command failed (non-zero exit code or tool_response failure).
//
// Devin sends tool_response as {"success": bool, "output": string, "error": string|null}. Even when
// a shell command exits non-zero, Devin sets success: true and appends "\nExit code: N" to output.
// Keeping the full output in command.output gives rules (and the writer's >4 KB Excerpter) every
// byte the model received, and parsing the trailing Exit code line records command.exit_code and
// raises severity to high on non-zero exit.
func applyDevinExecResult(event *asymptoteobserve.Event, toolName string, toolResponse map[string]interface{}) bool {
	if !strings.EqualFold(strings.TrimSpace(toolName), "exec") || toolResponse == nil {
		return false
	}
	output := getFirstStr(toolResponse, "output")
	if output == "" {
		output = getFirstStr(toolResponse, "error")
	}
	exitCode := 0
	hasExit := false
	if trimmed := strings.TrimRight(output, " \t\r\n"); strings.HasPrefix(trimmed, devinExecHeaderPrefix) {
		if match := devinExecExitLine().FindStringSubmatch(trimmed); match != nil {
			if code, err := strconv.Atoi(match[1]); err == nil {
				exitCode, hasExit = code, true
			}
		}
	}
	if hasExit {
		commandOf(event).ExitCode = &exitCode
	}
	if output != "" {
		commandOf(event).Output = output
		if event.Content == nil {
			event.Content = retainedContent(output)
		}
	}
	return (hasExit && exitCode != 0) || devinToolFailed(toolResponse)
}

// devinEditDiff builds a diff for Devin's edit tool with surrounding cat -n snippet context when
// tool_response.output carries one, falling back to diff.FromToolResponse otherwise.
func devinEditDiff(toolName, filePath string, toolInput, toolResponse map[string]interface{}) string {
	if strings.EqualFold(toolName, "edit") && toolResponse != nil {
		if output := getFirstStr(toolResponse, "output"); output != "" {
			oldStr := getFirstStr(toolInput, "old_string", "oldString", "old_str")
			newStr := getFirstStr(toolInput, "new_string", "newString", "new_str")
			if d := diff.FromDevinEdit(filePath, oldStr, newStr, output); d != "" {
				return d
			}
		}
	}
	return diff.FromToolResponse(toolName, toolInput, toolResponse)
}

// devinEditResult is what a Devin edit event carries beyond the edit itself: the tool's result as
// gen_ai.tool.call.result, when Devin returned a file snippet to the model in tool_response.output,
// so the tool result stays linked to the call. It is nil for any other call.
func devinEditResult(toolName string, toolResponse map[string]interface{}) *asymptoteobserve.Event {
	if !strings.EqualFold(toolName, "edit") || toolResponse == nil {
		return nil
	}
	if !diff.HasDevinEditSnippet(getFirstStr(toolResponse, "output")) {
		return nil
	}
	return &asymptoteobserve.Event{GenAI: &asymptoteobserve.GenAIInfo{
		Operation: &asymptoteobserve.GenAIOperationInfo{Name: "execute_tool"},
		Tool:      &asymptoteobserve.GenAIToolInfo{Name: toolName, Call: &asymptoteobserve.GenAIToolCallInfo{Result: toolResponse}},
	}}
}
