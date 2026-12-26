package cursorsession

import "testing"

// Cursor stores a prompt behind blocks saying when it was sent and which message it is. A synced
// prompt is what the person typed, as the hook reports it.
func TestSyncedPromptIsWhatWasTyped(t *testing.T) {
	const at = "<timestamp>Tuesday, Dec 8, 2026, 12:41 PM (UTC-5)</timestamp>"
	const address = "<message_address>\nconversation/3\n</message_address>"
	for stored, want := range map[string]string{
		"<user_query>\nRun ls\n</user_query>":                                         "Run ls",
		at + "\n<user_query>\nRun ls\n</user_query>":                                  "Run ls",
		at + "\n" + address + "\n<user_query>\nRun ls\n</user_query>":                 "Run ls",
		`<message_address id="3">x</message_address>` + "\n" + at + "Run ls":          "Run ls",
		"Why does <timestamp>x</timestamp> break the parser?":                         "Why does <timestamp>x</timestamp> break the parser?",
		"<attached_files>\na.go\n</attached_files>\n<user_query>\nfix\n</user_query>": "<attached_files>\na.go\n</attached_files>\nfix",
		at: at,
	} {
		ref := TraceRef{Kind: SourceTranscript, ID: "s1"}
		mapped := MapTrace(ref, []Record{{Order: 1, Type: "user_message", Content: stripUserQueryTags(stored)}}, MapOptions{})
		if len(mapped) != 1 || mapped[0].Event.Prompt.Text != want {
			t.Errorf("stored %q: mapped %+v, want prompt %q", stored, mapped, want)
		}
	}
}
