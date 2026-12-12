package asymptoteobserve

import "testing"

func TestEventWroteFile(t *testing.T) {
	for _, tc := range []struct {
		name   string
		action string
		op     string
		failed bool
		want   bool
	}{
		{"edit", "file.modified", "modify", false, true},
		{"create", "file.created", "create", false, true},
		{"deletion filed as a modification", "file.modified", "delete", false, true},
		{"read", "file.read", "read", false, false},
		{"failed edit keeps its file block", "tool.failed", "modify", true, false},
		{"proposed edit", "tool.invoked", "modify", false, false},
		{"approval of an edit", "approval.allowed", "modify", false, false},
		{"older writer's operation word", "tool.completed", "write", false, true},
		{"older writer's action", "file.deleted", "", false, true},
		{"tool with no file", "tool.completed", "", false, false},
	} {
		event := &Event{Event: EventInfo{Action: tc.action}}
		if tc.op != "" {
			event.File = &FileInfo{Path: "/repo/a.go", Operation: tc.op}
		}
		if tc.failed {
			event.Error = &ErrorInfo{Type: "tool_execution_failed"}
		}
		if got := EventWroteFile(event); got != tc.want {
			t.Errorf("%s: EventWroteFile = %v, want %v", tc.name, got, tc.want)
		}
	}
}
