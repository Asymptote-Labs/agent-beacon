package asymptoteobserve

import (
	"strings"
	"time"
)

// The GitHub Copilot runtime (Copilot CLI, and VS Code's Agent Host, which runs Copilot chats on
// it) hands the model a transformed prompt: a <current_datetime> block before what the person
// typed and, sometimes, <system_reminder> blocks after it. Its OTLP export carries that form and
// its session store keeps it as transformedContent beside the typed content.

const (
	copilotDatetimeOpen  = "<current_datetime>"
	copilotDatetimeClose = "</current_datetime>"
	copilotReminderOpen  = "<system_reminder>"
	copilotReminderClose = "</system_reminder>"
)

// IsCopilotRuntimeHarness reports whether a harness runs on the Copilot runtime, whose prompts
// CopilotPrompt unwraps.
func IsCopilotRuntimeHarness(harness string) bool {
	return harness == HarnessCopilotCLI || harness == HarnessVSCodeCopilot
}

// CopilotPrompt returns what the person typed from a Copilot runtime prompt: without a leading
// <current_datetime> block holding an RFC 3339 time and the whitespace after it, and without
// trailing <system_reminder> blocks that each start on a line of their own. Only those exact
// wrappers at the very start and end are removed, so a prompt that mentions the tags is unchanged,
// as is one whose unwrapped text would be empty. Every path reads a Copilot prompt through it, so
// the hook's typed text and the exported transformed text have one content hash.
func CopilotPrompt(text string) string {
	body, changed := text, false
	if rest, ok := strings.CutPrefix(body, copilotDatetimeOpen); ok {
		if end := strings.Index(rest, copilotDatetimeClose); end > 0 {
			if _, err := time.Parse(time.RFC3339Nano, rest[:end]); err == nil {
				body, changed = strings.TrimLeft(rest[end+len(copilotDatetimeClose):], " \t\r\n"), true
			}
		}
	}
	for {
		trimmed := strings.TrimRight(body, " \t\r\n")
		if !strings.HasSuffix(trimmed, copilotReminderClose) {
			break
		}
		start := strings.LastIndex(trimmed, copilotReminderOpen)
		if start < 0 || strings.Contains(trimmed[start:len(trimmed)-len(copilotReminderClose)], copilotReminderClose) {
			break
		}
		before := trimmed[:start]
		if before != "" && !strings.HasSuffix(before, "\n") {
			break
		}
		body, changed = strings.TrimRight(before, " \t\r\n"), true
	}
	if !changed || strings.TrimSpace(body) == "" {
		return text
	}
	return body
}

// CopilotPromptFor is CopilotPrompt for a harness on the Copilot runtime, and text unchanged for
// any other.
func CopilotPromptFor(harness, text string) string {
	if !IsCopilotRuntimeHarness(harness) {
		return text
	}
	return CopilotPrompt(text)
}
