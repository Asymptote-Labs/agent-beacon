package cmd

// qwenToolFailed reports whether a post-tool payload describes a tool that failed.
//
// Two independent signals, because either can arrive alone. `hook_event_name` is
// "PostToolUseFailure" when Qwen routes the failure to that event, and `error` carries the message;
// a payload delivered through the PostToolUse hook with an error set is still a failure. Reading
// only the event name would miss the second, and reading only `error` would miss an interrupt that
// Qwen reports with `is_interrupt` and an empty message.
func qwenToolFailed(input map[string]interface{}) bool {
	if getFirstStr(input, "hook_event_name") == "PostToolUseFailure" {
		return true
	}
	if getFirstStr(input, "error") != "" {
		return true
	}
	interrupted, _ := input["is_interrupt"].(bool)
	return interrupted
}
