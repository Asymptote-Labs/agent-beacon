package asymptoteobserve

import "testing"

func TestCopilotPromptUnwrapsTheRuntimesBlocks(t *testing.T) {
	const reminder = "\n\n<system_reminder>\nThe user may be away.\n</system_reminder>"
	for name, tc := range map[string]struct{ in, want string }{
		"offset, three-digit millis": {"<current_datetime>2026-05-24T17:44:52.234-04:00</current_datetime>\n\nfix the build", "fix the build"},
		"Z, one-digit millis":        {"<current_datetime>2026-05-24T21:44:52.2Z</current_datetime>\n\nfix the build", "fix the build"},
		"offset, two-digit millis":   {"<current_datetime>2026-05-24T17:44:52.23+05:30</current_datetime>\nfix the build", "fix the build"},
		"no millis":                  {"<current_datetime>2026-05-24T21:44:52Z</current_datetime>\n\nfix the build", "fix the build"},
		"with a reminder":            {"<current_datetime>2026-05-24T17:44:52.234-04:00</current_datetime>\n\nfix the build" + reminder, "fix the build"},
		"two reminders":              {"<current_datetime>2026-05-24T21:44:52.234Z</current_datetime>\n\nfix\nthe build" + reminder + reminder + "\n", "fix\nthe build"},
		"a reminder alone":           {"fix the build" + reminder, "fix the build"},
		"bare text":                  {"fix the build\n", "fix the build\n"},
		"the tag mid-text":           {"why does <current_datetime>2026-05-24T21:44:52Z</current_datetime> appear?", "why does <current_datetime>2026-05-24T21:44:52Z</current_datetime> appear?"},
		"a reminder mid-text":        {"explain <system_reminder>x</system_reminder> please", "explain <system_reminder>x</system_reminder> please"},
		"a reminder ending a line":   {"explain <system_reminder>x</system_reminder>", "explain <system_reminder>x</system_reminder>"},
		"not a time":                 {"<current_datetime>tomorrow</current_datetime>\n\nfix the build", "<current_datetime>tomorrow</current_datetime>\n\nfix the build"},
		"unclosed":                   {"<current_datetime>2026-05-24T21:44:52Z\n\nfix the build", "<current_datetime>2026-05-24T21:44:52Z\n\nfix the build"},
		"nothing typed":              {"<current_datetime>2026-05-24T21:44:52Z</current_datetime>\n\n", "<current_datetime>2026-05-24T21:44:52Z</current_datetime>\n\n"},
	} {
		if got := CopilotPrompt(tc.in); got != tc.want {
			t.Errorf("%s: CopilotPrompt = %q, want %q", name, got, tc.want)
		}
	}
}

func TestCopilotPromptForLeavesOtherRuntimesAlone(t *testing.T) {
	const wrapped = "<current_datetime>2026-05-24T21:44:52.234Z</current_datetime>\n\nhi"
	for harness, want := range map[string]string{HarnessCopilotCLI: "hi", HarnessVSCodeCopilot: "hi", HarnessClaudeCode: wrapped} {
		if got := CopilotPromptFor(harness, wrapped); got != want {
			t.Errorf("%s: CopilotPromptFor = %q, want %q", harness, got, want)
		}
	}
}
