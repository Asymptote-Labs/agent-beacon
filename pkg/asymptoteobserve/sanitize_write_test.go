package asymptoteobserve

import "testing"

// A writer names a call's action from the call as the runtime reported it: a tool argument the
// sanitizer redacts must not give the written line another action than every other capture path
// names for the same call. Sanitizing alone, as readers and share bundles do, adds no action.
func TestPrepareEventForWriteNamesTheActionBeforeSanitizing(t *testing.T) {
	const argument = "upload with AKIAIOSFODNN7EXAMPLE"
	call := func() Event {
		event := withActionCall(actionEvent("claude_code", CollectionMethodHook, "file.read", "s1"), "toolu_1")
		event.Tool = &ToolInfo{Name: "Read", Argument: argument}
		return event
	}
	want := ActionOf(call())
	if !want.Valid() {
		t.Fatalf("fixture names no action: %+v", want)
	}

	if read := SanitizeEvent(call(), DefaultMaxEventBytes); read.Action != nil {
		t.Fatalf("SanitizeEvent added an action: %+v", read.Action)
	}
	written := PrepareEventForWrite(call(), DefaultMaxEventBytes, EventSanitizeOptions{RedactSecrets: true})
	if written.Tool.Argument == argument {
		t.Fatalf("fixture's argument was not redacted: %q", written.Tool.Argument)
	}
	if written.Action == nil || *written.Action != *want {
		t.Fatalf("written action = %+v, want %+v", written.Action, want)
	}
}
