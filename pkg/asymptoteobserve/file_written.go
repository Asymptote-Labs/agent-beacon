package asymptoteobserve

import "strings"

// Which events changed a file is asked by every view that lists changed files: the Files Changed,
// Prompts and Skills lenses, the trace diff, and the git evidence that links commits to sessions.
// Each used to keep its own action and operation sets, and they disagreed on a failed edit and on
// a call that was only proposed. The rule lives here, beside the event, so the trace projection can
// stamp it and every reader asks the same question of the same fields.

// fileWriteOperations are the file.operation words that say a file's contents or place changed.
// "write", "edit" and "move" are spellings some writers used before the vocabulary settled on
// create, modify and rename; a log written then is still read.
var fileWriteOperations = map[string]bool{
	"create": true, "modify": true, "delete": true, "rename": true, "copy": true,
	"write": true, "edit": true, "move": true,
}

// fileWriteActions are the actions that say a file changed whatever its operation says.
// "file.deleted" and "file.edited" are actions older writers used.
var fileWriteActions = map[string]bool{
	"file.created": true, "file.modified": true, "file.deleted": true, "file.edited": true,
}

// IsFileWriteOperation reports whether a file.operation value says the file changed: created,
// modified, deleted, renamed or copied to. A read, and an empty operation, do not.
func IsFileWriteOperation(operation string) bool {
	return fileWriteOperations[strings.ToLower(strings.TrimSpace(operation))]
}

// IsFileWriteAction reports whether an action is one of the file-changing actions.
func IsFileWriteAction(action string) bool {
	return fileWriteActions[strings.ToLower(strings.TrimSpace(action))]
}

// EventWroteFile reports whether event records a file that was changed: a finished call whose
// action or file.operation says it wrote. A call that failed wrote nothing, even though it keeps
// the file block that names what it tried to change; a call that was only proposed (tool.invoked,
// a pre-tool event) or decided on (approval.*, policy.*) has not run yet.
func EventWroteFile(event *Event) bool {
	if event == nil || event.Error != nil {
		return false
	}
	action := strings.ToLower(strings.TrimSpace(event.Event.Action))
	switch {
	case action == "tool.failed" || action == "tool.invoked" || action == "tool_call",
		strings.HasPrefix(action, "approval.") || strings.HasPrefix(action, "policy."):
		return false
	case IsFileWriteAction(action):
		return true
	}
	return event.File != nil && IsFileWriteOperation(event.File.Operation)
}
