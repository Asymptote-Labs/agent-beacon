package asymptoteobserve

import (
	"encoding/json"
	"testing"
)

func mergedJSON(t *testing.T, e Event) string {
	t.Helper()
	data, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func permutations(events []Event) [][]Event {
	if len(events) <= 1 {
		return [][]Event{append([]Event(nil), events...)}
	}
	var out [][]Event
	for i := range events {
		rest := append(append([]Event(nil), events[:i]...), events[i+1:]...)
		for _, perm := range permutations(rest) {
			out = append(out, append([]Event{events[i]}, perm...))
		}
	}
	return out
}

// One failed Bash call reported three ways. Each report holds part of it: the hook the output,
// exit code and high severity; the export the duration; the sync only that it ran. The merged
// action holds all of it, whichever report arrived first.
func claudeBashReports() []Event {
	hook := withActionCall(actionEvent("claude_code", CollectionMethodHook, "command.executed", "s1"), "toolu_1")
	hook.Timestamp = "2026-12-04T10:00:02.000000000Z"
	hook.Event.ID = "hook-1"
	hook.Event.Fidelity = FidelityObserved
	hook.Severity = SeverityHigh
	hook.Session.WorkingDirectory = "/repo"
	code := 1
	hook.Command = &CommandInfo{Command: "go test ./...", Output: "FAIL", ExitCode: &code}
	hook.Content = &ContentInfo{Retention: ContentRetentionFull, Included: true, Hash: "h-out", Bytes: 4}
	hook.Message = "Shell command executed"

	otlp := withActionCall(actionEvent("claude_code", CollectionMethodOTLP, "command.executed", "s1"), "toolu_1")
	otlp.Timestamp = "2026-12-04T10:00:07.000000000Z"
	otlp.Event.ID = "otlp-1"
	otlp.Event.Fidelity = FidelityObserved
	otlp.Command = &CommandInfo{Command: "go test ./...", DurationMS: 812}
	otlp.Content = &ContentInfo{Retention: ContentRetentionMetadata}
	otlp.Message = "claude_code.tool_result"

	pre := withActionCall(actionEvent("claude_code", CollectionMethodHook, "tool.invoked", "s1"), "toolu_1")
	pre.Timestamp = "2026-12-04T10:00:01.000000000Z"
	pre.Event.ID = "pre-1"
	pre.Event.Fidelity = FidelityObserved
	pre.Tool = &ToolInfo{Name: "Bash", Command: "go test ./..."}
	pre.Message = "Tool invocation observed"

	sync := withActionCall(actionEvent("claude_code", CollectionMethodPoll, "tool.failed", "s1"), "toolu_1")
	sync.Timestamp = "2026-12-04T10:00:03.000000000Z"
	sync.Event.ID = "sync-1"
	sync.Event.Fidelity = FidelityObserved
	sync.Severity = SeverityMedium
	return []Event{hook, otlp, pre, sync}
}

func TestMergeReportsCombinesWhatEachPathKnows(t *testing.T) {
	reports := claudeBashReports()
	merged := MergeReports("action-1", reports)
	if merged.Event.ID != "action-1" || merged.Event.Action != "command.executed" || merged.Severity != SeverityHigh {
		t.Fatalf("merged identity = %s %s %s, want action-1 command.executed high", merged.Event.ID, merged.Event.Action, merged.Severity)
	}
	if merged.Timestamp != "2026-12-04T10:00:01.000000000Z" {
		t.Fatalf("timestamp = %s, want the earliest report's", merged.Timestamp)
	}
	if merged.Command == nil || merged.Command.Output != "FAIL" || merged.Command.ExitCode == nil || *merged.Command.ExitCode != 1 || merged.Command.DurationMS != 812 {
		t.Fatalf("command = %+v, want the hook's output and exit code with the export's duration", merged.Command)
	}
	if merged.Session == nil || merged.Session.WorkingDirectory != "/repo" {
		t.Fatalf("session = %+v, want the hook's working directory", merged.Session)
	}
	if merged.Content == nil || !merged.Content.Included || merged.Content.Hash != "h-out" {
		t.Fatalf("content = %+v, want the retained text's marker whole", merged.Content)
	}
	if merged.Tool == nil || merged.Tool.Name != "Bash" {
		t.Fatalf("tool = %+v, want the pre-tool hook's tool name", merged.Tool)
	}
	if merged.Sequence != 0 || merged.Truncated {
		t.Fatalf("sequence %d truncated %v, want neither", merged.Sequence, merged.Truncated)
	}
}

// The merge is a function of the set of reports: arrival order and repeated delivery change
// nothing.
func TestMergeReportsIgnoresOrderAndRepeats(t *testing.T) {
	reports := claudeBashReports()
	want := mergedJSON(t, MergeReports("a", reports))
	for _, perm := range permutations(reports) {
		if got := mergedJSON(t, MergeReports("a", perm)); got != want {
			t.Fatalf("order %s %s %s %s merged differently:\n%s\nwant\n%s", perm[0].Event.ID, perm[1].Event.ID, perm[2].Event.ID, perm[3].Event.ID, got, want)
		}
	}
	repeated := append(append([]Event(nil), reports...), reports[1], reports[0])
	if got := mergedJSON(t, MergeReports("a", repeated)); got != want {
		t.Fatalf("a report delivered twice changed the action:\n%s\nwant\n%s", got, want)
	}
}

func TestMergeReportsTakesTheMostDecisiveApproval(t *testing.T) {
	var reports []Event
	for i, action := range []string{"approval.requested", "approval.denied", "approval.allowed"} {
		e := withActionCall(actionEvent("claude_code", CollectionMethodOTLP, action, "s1"), "toolu_1")
		e.Event.ID = string(rune('a' + i))
		reports = append(reports, e)
	}
	if got := MergeReports("x", reports).Event.Action; got != "approval.denied" {
		t.Fatalf("action = %s, want approval.denied", got)
	}
}

// A log holds hook, export and sync reports of one session's actions interleaved with another
// session's, and lines written before writers stamped actions. Each action is one view, in the
// order it was first reported; a report naming no action is a view of its own.
func TestProjectGroupsReportsIntoActions(t *testing.T) {
	bash := claudeBashReports()
	legacyPrompt := actionEvent("claude_code", CollectionMethodHook, "prompt.submitted", "s1")
	legacyPrompt.Prompt = &PromptInfo{ID: "p-1", Text: "run the tests"}
	legacyPrompt.Event.ID = "prompt-hook"
	stampedPrompt := actionEvent("claude_code", CollectionMethodOTLP, "prompt.submitted", "s1")
	stampedPrompt.Prompt = &PromptInfo{ID: "p-1"}
	stampedPrompt.Event.ID = "prompt-otlp"
	StampAction(&stampedPrompt)
	other := withActionCall(actionEvent("claude_code", CollectionMethodHook, "command.executed", "s2"), "toolu_1")
	other.Event.ID = "other-session"
	lifecycle := actionEvent("claude_code", CollectionMethodHook, "session.started", "s1")
	lifecycle.Event.ID = "start"

	log := []Event{lifecycle, legacyPrompt, bash[2], other, bash[0], stampedPrompt, bash[3], bash[1]}
	views := Project(log)
	got := make([]string, len(views))
	for i, v := range views {
		got[i] = v.Kind + ":" + itoaAction(len(v.Reports))
	}
	want := []string{":1", "prompt:2", "tool_call:4", "tool_call:1"}
	if len(got) != len(want) {
		t.Fatalf("views = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("views = %v, want %v", got, want)
		}
	}
	if views[0].ID != "start" {
		t.Fatalf("an unnamed report's view is %s, want its own event id", views[0].ID)
	}
	if prompt := views[1].Event; prompt.Prompt == nil || prompt.Prompt.Text != "run the tests" {
		t.Fatalf("prompt view = %+v, want the hook's text on the export's prompt", prompt.Prompt)
	}
	if methods := views[2].Methods(); len(methods) != 3 || methods[0] != CollectionMethodHook || methods[1] != CollectionMethodOTLP || methods[2] != CollectionMethodPoll {
		t.Fatalf("methods = %v, want hook, otlp, poll", methods)
	}
}

// Devin's models reuse call ids within a session (read_12). Each path reports the id's calls in
// order, so the n-th call on one path is the n-th on another, however the paths interleave.
func TestProjectSplitsAReusedCallIDIntoItsCalls(t *testing.T) {
	report := func(method, action, id string) Event {
		e := withActionCall(actionEvent("devin-cli", method, action, "s1"), "read_12")
		e.Event.ID = id
		return e
	}
	hook := []Event{report(CollectionMethodHook, "tool.invoked", "h1"), report(CollectionMethodHook, "file.read", "h2"), report(CollectionMethodHook, "tool.invoked", "h3"), report(CollectionMethodHook, "file.read", "h4")}
	sync := []Event{report(CollectionMethodPoll, "tool.invoked", "p1"), report(CollectionMethodPoll, "file.read", "p2"), report(CollectionMethodPoll, "tool.invoked", "p3"), report(CollectionMethodPoll, "file.read", "p4")}
	for name, log := range map[string][]Event{
		"hook first":  append(append([]Event(nil), hook...), sync...),
		"sync first":  append(append([]Event(nil), sync...), hook...),
		"interleaved": {hook[0], sync[0], sync[1], hook[1], hook[2], sync[2], hook[3], sync[3]},
	} {
		views := Project(log)
		if len(views) != 2 {
			t.Fatalf("%s: %d actions, want the id's two calls", name, len(views))
		}
		for i, v := range views {
			ids := map[string]bool{}
			for _, r := range v.Reports {
				ids[r.Event.ID] = true
			}
			first, second := "h1", "h3"
			if i == 1 {
				first, second = "h3", "h1"
			}
			if len(v.Reports) != 4 || !ids[first] || ids[second] {
				t.Fatalf("%s: call %d holds %v", name, i+1, ids)
			}
		}
		if views[0].ID == views[1].ID {
			t.Fatalf("%s: the two calls share an id", name)
		}
	}
}

// Every capture path derives one call-keyed event.id for a call, so the hook's and the export's
// reports of a Bash call share it. Each is still a report of its own: whichever was written first,
// the action keeps the hook's output and the export's duration, and names both paths.
func TestProjectKeepsReportsThatShareAnEventID(t *testing.T) {
	bash := claudeBashReports()
	hook, otlp := bash[0], bash[1]
	otlp.Event.ID = hook.Event.ID
	for name, log := range map[string][]Event{"hook first": {hook, otlp}, "export first": {otlp, hook}} {
		views := Project(log)
		if len(views) != 1 {
			t.Fatalf("%s: %d actions, want 1", name, len(views))
		}
		if c := views[0].Event.Command; c == nil || c.Output != "FAIL" || c.DurationMS != 812 {
			t.Fatalf("%s: command = %+v, want the hook's output and the export's duration", name, c)
		}
		if methods := views[0].Methods(); len(methods) != 2 {
			t.Fatalf("%s: methods = %v, want hook and otlp", name, methods)
		}
	}
}

// A report that names no action is an action of its own, even beside another report with its
// event.id: VS Code Copilot reuses call_0, and two runs of one command under it are two calls.
func TestProjectKeepsUnnamedReportsApart(t *testing.T) {
	first := withActionCall(actionEvent("vscode_copilot", CollectionMethodHook, "command.executed", "s1"), "call_0")
	first.Event.ID = "same"
	first.Command = &CommandInfo{Command: "ls", Output: "a"}
	second := first
	second.Command = &CommandInfo{Command: "ls", Output: "b"}
	views := Project([]Event{first, second})
	if len(views) != 2 || views[0].ID == views[1].ID || views[1].Event.Command.Output != "b" {
		t.Fatalf("views = %d, want both runs as actions of their own", len(views))
	}
}

// One Oh My Pi edit writes a result line for each file it changed. They are one call; the id's
// next invocation is its next call. A view names itself, whatever its reports carried.
func TestProjectKeepsEveryResultLineInItsCall(t *testing.T) {
	report := func(action, path, id string) Event {
		e := withActionCall(actionEvent("omp", CollectionMethodPlugin, action, "s1"), "toolu_edit")
		e.Event.ID = id
		if path != "" {
			e.File = &FileInfo{Path: path}
		}
		return e
	}
	views := Project([]Event{
		report("tool.invoked", "", "i1"), report("file.modified", "a.go", "m1"), report("file.modified", "b.go", "m2"),
		report("file.modified", "c.go", "m3"), report("tool.invoked", "", "i2"), report("file.modified", "d.go", "m4"),
	})
	if len(views) != 2 || len(views[0].Reports) != 4 || len(views[1].Reports) != 2 {
		t.Fatalf("views = %d, want the edit's four reports and the next call's two", len(views))
	}
	for _, v := range views {
		if v.Event.Action == nil || v.Event.Action.ID != v.ID || v.Event.Action.Kind != ActionKindToolCall {
			t.Fatalf("view %s carries action %+v, want its own", v.ID, v.Event.Action)
		}
	}
}

// An approval a hook inferred because it let the call run never overrides what the export
// observed, so the merge cannot present an assumed grant as an observed one.
func TestMergeReportsKeepsWhatWasObserved(t *testing.T) {
	inferred := withActionCall(actionEvent("codex_cli", CollectionMethodHook, "approval.allowed", "s1"), "call_1")
	inferred.Event.ID = "inferred"
	inferred.Event.Fidelity = FidelityInferred
	observed := withActionCall(actionEvent("codex_cli", CollectionMethodOTLP, "approval.requested", "s1"), "call_1")
	observed.Event.ID = "observed"
	observed.Event.Fidelity = FidelityObserved
	merged := MergeReports("a", []Event{inferred, observed})
	if merged.Event.Action != "approval.requested" || merged.Event.Fidelity != FidelityObserved {
		t.Fatalf("merged = %s/%s, want the observed request", merged.Event.Action, merged.Event.Fidelity)
	}
}

func itoaAction(n int) string {
	data, _ := json.Marshal(n)
	return string(data)
}
