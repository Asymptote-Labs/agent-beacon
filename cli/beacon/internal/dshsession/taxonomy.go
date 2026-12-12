package dshsession

import (
	"strings"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// What each DeepSeek Harness tool does -- its catalog, the editor's operations and the exit-code
// marker -- is toolclass.DeepSeek's, shared with the hook adapter. The command line is read here.

// commandFromCall is the shell command line a call carries. str_replace_editor's `command`
// argument names an editor operation (create, str_replace, insert, view), not a command line, as
// the hook adapter reads it too.
func commandFromCall(call toolCall) string {
	if strings.EqualFold(strings.TrimSpace(call.Name), "str_replace_editor") {
		return ""
	}
	return asymptoteobserve.ToolCommandLine(call.Name, call.Arguments)
}
