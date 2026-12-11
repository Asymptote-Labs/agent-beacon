package asymptoteobserve

import (
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"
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

// A view says when and where its action happened and which report each merged field came from.
func TestProjectNamesWhereEachFieldCameFrom(t *testing.T) {
	bash := claudeBashReports() // 0 hook command.executed, 1 otlp, 2 pre-tool hook, 3 sync tool.failed
	view := Project(bash)[0]
	if view.FirstAt != bash[2].Timestamp || view.LastAt != bash[1].Timestamp {
		t.Fatalf("first %s last %s, want the pre-tool hook's and the export's", view.FirstAt, view.LastAt)
	}
	if len(view.Sessions) != 1 || view.Sessions[0] != "s1" || view.ReplaySessions != nil {
		t.Fatalf("sessions %v replays %v, want s1 only", view.Sessions, view.ReplaySessions)
	}
	for field, want := range map[string]string{
		"command.output": "[0]", "content": "[0]", "event.action": "[0]", "severity": "[0]",
		"timestamp": "[2]", "tool": "[2]", "command": "[0 1]",
	} {
		if got := fmt.Sprint(view.Sources[field]); got != want {
			t.Fatalf("sources[%s] = %s, want %s (all: %v)", field, got, want, view.Sources)
		}
	}

	report := func(action, path, id string) Event {
		e := withActionCall(actionEvent("omp", CollectionMethodPlugin, action, "s1"), "toolu_edit")
		e.Event.ID = id
		if path != "" {
			e.File = &FileInfo{Path: path}
		}
		return e
	}
	multi := Project([]Event{report("tool.invoked", "", "i1"), report("file.modified", "a.go", "m1"), report("file.modified", "b.go", "m2"), report("file.modified", "a.go", "m3")})[0]
	if len(multi.Files) != 2 || multi.Files[0].Path != "a.go" || multi.Files[1].Path != "b.go" {
		t.Fatalf("files = %+v, want a.go and b.go once each", multi.Files)
	}

	original := actionEvent("claude_code", CollectionMethodPoll, "prompt.submitted", "s1")
	original.Prompt = &PromptInfo{ID: "p1", Text: "hi"}
	original.Event.ID = "orig"
	copied := original
	copied.Session = &SessionInfo{ID: "s2-fork"}
	StampReplay(&copied, "s1")
	prompt := Project([]Event{original, copied})[0]
	if fmt.Sprint(prompt.Sessions, prompt.ReplaySessions) != "[s1] [s2-fork]" {
		t.Fatalf("sessions %v replays %v, want s1 and the fork as a replay", prompt.Sessions, prompt.ReplaySessions)
	}
	if alone := Project([]Event{original})[0]; alone.Sources != nil || alone.FirstAt != original.Timestamp {
		t.Fatalf("one report's provenance = %+v, want no sources and its own time", alone.Provenance)
	}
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

// A runtime that reuses call ids issues one id to several calls, and to each call's approval. With
// no uid to name each approval, every approval of the id is counted on its path as its calls are:
// a later denial is an approval of its own and never hides an earlier grant, and a path that
// records decisions alone (Devin CLI's session store, one denial per rejected call) has its n-th
// decision matched to the n-th approval another path reports.
func TestProjectSplitsAReusedCallIDsApprovals(t *testing.T) {
	report := func(harness, method, action, id string) Event {
		e := withActionCall(actionEvent(harness, method, action, "s1"), "read_12")
		e.Event.ID = id
		return e
	}
	approvals := func(log []Event) []string {
		var out []string
		for _, v := range Project(log) {
			var ids []string
			for _, r := range v.Reports {
				ids = append(ids, r.Event.ID)
			}
			sort.Strings(ids)
			out = append(out, strings.Join(ids, "+")+"="+v.Event.Event.Action)
		}
		return out
	}

	kimi := []Event{
		report("kimi_code", CollectionMethodHook, "approval.requested", "h1"),
		report("kimi_code", CollectionMethodHook, "approval.allowed", "h2"),
		report("kimi_code", CollectionMethodHook, "approval.requested", "h3"),
		report("kimi_code", CollectionMethodHook, "approval.denied", "h4"),
	}
	if got, want := strings.Join(approvals(kimi), " "), "h1+h2=approval.allowed h3+h4=approval.denied"; got != want {
		t.Fatalf("Kimi approvals = %s, want %s", got, want)
	}

	devin := []Event{
		report("devin-cli", CollectionMethodHook, "approval.requested", "h1"),
		report("devin-cli", CollectionMethodPoll, "approval.denied", "p1"),
		report("devin-cli", CollectionMethodHook, "approval.denied", "h2"),
		report("devin-cli", CollectionMethodHook, "approval.requested", "h3"),
		report("devin-cli", CollectionMethodPoll, "approval.denied", "p2"),
		report("devin-cli", CollectionMethodHook, "approval.denied", "h4"),
	}
	if got, want := strings.Join(approvals(devin), " "), "h1+h2+p1=approval.denied h3+h4+p2=approval.denied"; got != want {
		t.Fatalf("Devin approvals = %s, want %s", got, want)
	}
}

// An Oh My Pi edit that changed three files reports one result per file, the lines of one record.
// When the edit's invocation is before the log's start -- rotated out of the window -- its three
// results are still one call, and the id's next call is counted on from it. A path that reports
// results alone starts a call at a result naming a file the latest call already reported, and at
// one written at another instant: the id's next call, on another file.
func TestProjectCountsACallWhoseInvocationIsBeforeTheLog(t *testing.T) {
	report := func(action, path, id, at string) Event {
		e := withActionCall(actionEvent("omp", CollectionMethodPlugin, action, "s1"), "edit_1")
		e.Event.ID = id
		e.Timestamp = at
		if path != "" {
			e.File = &FileInfo{Path: path}
		}
		return e
	}
	calls := func(log []Event) []string {
		var out []string
		for _, v := range Project(log) {
			var ids []string
			for _, r := range v.Reports {
				ids = append(ids, r.Event.ID)
			}
			out = append(out, strings.Join(ids, "+"))
		}
		return out
	}
	const t0, t1, t2 = "2026-05-01T10:00:00Z", "2026-05-01T10:00:05Z", "2026-05-01T10:00:09Z"
	edge := []Event{
		report("file.modified", "a.go", "r1", t0), report("file.modified", "b.go", "r2", t0), report("file.modified", "c.go", "r3", t0),
		report("tool.invoked", "", "i2", t1), report("file.modified", "a.go", "r4", t1),
	}
	if got := strings.Join(calls(edge), " "); got != "r1+r2+r3 i2+r4" {
		t.Fatalf("calls = %s, want the edit's three files as one call, then the next call", got)
	}
	again := []Event{report("file.modified", "a.go", "r1", t0), report("file.modified", "a.go", "r2", t0)}
	if got := strings.Join(calls(again), " "); got != "r1 r2" {
		t.Fatalf("calls = %s, want a call per change of the same file", got)
	}
	next := []Event{report("file.modified", "a.go", "r1", t0), report("file.modified", "b.go", "r2", t2)}
	if got := strings.Join(calls(next), " "); got != "r1 r2" {
		t.Fatalf("calls = %s, want the id's next call on another file as a call of its own", got)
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
// event.id: VS Code Copilot reuses call_0, and two runs of one command under it are two calls. The
// same line read twice is still one.
func TestProjectKeepsUnnamedReportsApart(t *testing.T) {
	first := withActionCall(actionEvent("vscode_copilot", CollectionMethodHook, "command.executed", "s1"), "call_0")
	first.Event.ID = "same"
	first.Timestamp = "2026-12-04T10:00:00Z"
	first.Command = &CommandInfo{Command: "ls", Output: "a"}
	second := first
	second.Timestamp = "2026-12-04T10:00:05Z"
	second.Command = &CommandInfo{Command: "ls", Output: "b"}
	views := Project([]Event{first, first, second, second})
	if len(views) != 2 || views[0].ID == views[1].ID || views[1].Event.Command.Output != "b" {
		t.Fatalf("views = %d, want both runs as actions of their own, each read twice", len(views))
	}
	if views[0].ID != "same" || len(views[1].ID) != 36 {
		t.Fatalf("ids = %q %q, want the event.id and a UUID derived from it", views[0].ID, views[1].ID)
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

// A hook writes exit_code 0 for a command that succeeded: a present 0 is what it saw, not a
// field left for another report to fill.
func TestMergeReportsKeepsAZeroExitCode(t *testing.T) {
	zero, two := 0, 2
	hook := withActionCall(actionEvent("claude_code", CollectionMethodHook, "command.executed", "s1"), "toolu_1")
	hook.Event.ID = "hook"
	hook.Command = &CommandInfo{Command: "true", ExitCode: &zero}
	otlp := withActionCall(actionEvent("claude_code", CollectionMethodOTLP, "command.executed", "s1"), "toolu_1")
	otlp.Event.ID = "otlp"
	otlp.Command = &CommandInfo{Command: "true", ExitCode: &two, DurationMS: 4}
	for _, perm := range permutations([]Event{hook, otlp}) {
		merged := MergeReports("a", perm)
		if c := merged.Command; c == nil || c.ExitCode == nil || *c.ExitCode != 0 || c.DurationMS != 4 {
			t.Fatalf("command = %+v, want the hook's exit code 0 and the export's duration", c)
		}
	}
}

// A prompt the hook cut at its byte limit, and the same prompt whole from the transcript: the
// action shows the whole text, with the marker that describes it, and is not cut.
func TestMergeReportsTakesTextAndMarkerFromOneReport(t *testing.T) {
	prompt := func(method, id, text string, truncated bool, content *ContentInfo) Event {
		e := actionEvent("claude_code", method, "prompt.submitted", "s1")
		e.Event.ID = id
		e.Prompt = &PromptInfo{ID: "p1", Text: text}
		e.Truncated = truncated
		e.Content = content
		return e
	}
	hook := prompt(CollectionMethodHook, "hook", "hello wor", true, &ContentInfo{Retention: ContentRetentionFull, Included: true, Hash: "h-cut", Bytes: 9})
	poll := prompt(CollectionMethodPoll, "poll", "hello world", false, &ContentInfo{Retention: ContentRetentionFull, Included: true, Hash: "h-whole", Bytes: 11})
	for _, perm := range permutations([]Event{hook, poll}) {
		merged := MergeReports("a", perm)
		if merged.Prompt.Text != "hello world" || merged.Content == nil || merged.Content.Hash != "h-whole" || merged.Truncated {
			t.Fatalf("merged = %q %+v truncated %v, want the whole text, its marker, not cut", merged.Prompt.Text, merged.Content, merged.Truncated)
		}
	}

	// A metadata-only hook kept no text; the transcript's text has no marker. The metadata
	// marker does not describe that text, so the action carries none.
	metadata := prompt(CollectionMethodHook, "hook", "", false, &ContentInfo{Retention: ContentRetentionMetadata})
	bare := prompt(CollectionMethodPoll, "poll", "hello world", false, nil)
	for _, perm := range permutations([]Event{metadata, bare}) {
		merged := MergeReports("a", perm)
		if merged.Prompt.Text != "hello world" || merged.Content != nil {
			t.Fatalf("merged = %q %+v, want the text with no marker", merged.Prompt.Text, merged.Content)
		}
	}

	// With no text anywhere, the marker says what was kept.
	alone := MergeReports("a", []Event{metadata, prompt(CollectionMethodOTLP, "otlp", "", false, nil)})
	if alone.Content == nil || alone.Content.Retention != ContentRetentionMetadata {
		t.Fatalf("content = %+v, want the hook's metadata marker", alone.Content)
	}
}

// raw is the input one path read; combining two paths' raw would make a block no path wrote.
func TestMergeReportsTakesRawFromOneReport(t *testing.T) {
	hook := withActionCall(actionEvent("claude_code", CollectionMethodHook, "command.executed", "s1"), "toolu_1")
	hook.Event.ID = "hook"
	hook.Raw = map[string]interface{}{"tool_input": "ls"}
	otlp := withActionCall(actionEvent("claude_code", CollectionMethodOTLP, "command.executed", "s1"), "toolu_1")
	otlp.Event.ID = "otlp"
	otlp.Raw = map[string]interface{}{"attributes": "x"}
	merged := MergeReports("a", []Event{otlp, hook})
	if len(merged.Raw) != 1 || merged.Raw["tool_input"] != "ls" {
		t.Fatalf("raw = %v, want the hook's raw whole", merged.Raw)
	}
}

// retainedTextFields is the list of what StripToMetadata removes. Every field of an event is
// filled, stripped, and what went missing must be the list, so a text field added to either
// without the other fails here.
func TestRetainedTextFieldsAreWhatMetadataOnlyRemoves(t *testing.T) {
	var full Event
	fillAll(reflect.ValueOf(&full).Elem(), 0)
	stripped := full
	StripToMetadata(&stripped, nil)
	var removed []string
	diffPaths(eventMap(full), eventMap(stripped), "", &removed)
	var want []string
	for _, field := range retainedTextFields {
		want = append(want, strings.Join(field, "."))
	}
	sort.Strings(removed)
	sort.Strings(want)
	if strings.Join(removed, ",") != strings.Join(want, ",") {
		t.Fatalf("StripToMetadata removes\n%v\nretainedTextFields lists\n%v", removed, want)
	}
}

// fillAll gives every exported field under v a value.
func fillAll(v reflect.Value, depth int) {
	if depth > 8 {
		return
	}
	switch v.Kind() {
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
		fillAll(v.Elem(), depth+1)
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			if v.Type().Field(i).IsExported() {
				fillAll(v.Field(i), depth+1)
			}
		}
	case reflect.String:
		v.SetString("1")
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		v.SetInt(1)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		v.SetUint(1)
	case reflect.Float32, reflect.Float64:
		v.SetFloat(1)
	case reflect.Slice:
		s := reflect.MakeSlice(v.Type(), 1, 1)
		fillAll(s.Index(0), depth+1)
		v.Set(s)
	case reflect.Map:
		m := reflect.MakeMap(v.Type())
		key, value := reflect.New(v.Type().Key()).Elem(), reflect.New(v.Type().Elem()).Elem()
		fillAll(key, depth+1)
		fillAll(value, depth+1)
		m.SetMapIndex(key, value)
		v.Set(m)
	case reflect.Interface:
		v.Set(reflect.ValueOf("1"))
	}
}

// diffPaths adds to removed the path of every field of before that after lacks or holds
// differently, but content, whose marker the strip rewrites.
func diffPaths(before, after map[string]interface{}, prefix string, removed *[]string) {
	for key, value := range before {
		path := prefix + key
		if path == "content" {
			continue
		}
		other, ok := after[key]
		inner, isMap := value.(map[string]interface{})
		otherInner, otherIsMap := other.(map[string]interface{})
		switch {
		case !ok:
			*removed = append(*removed, path)
		case isMap && otherIsMap:
			diffPaths(inner, otherInner, path+".", removed)
		case !reflect.DeepEqual(value, other):
			*removed = append(*removed, path)
		}
	}
}

// A Claude Code request reported by its OTLP api_request (session.activity) and its transcript
// (token.usage) is token.usage, whichever path sorts first.
func TestMergeReportsNamesAModelRequestTokenUsage(t *testing.T) {
	otlp := withRequest(actionEvent("claude_code", CollectionMethodOTLP, "session.activity", "s1"), "req_1", true)
	otlp.Event.ID = "otlp"
	otlp.Event.Category = "session"
	poll := withRequest(actionEvent("claude_code", CollectionMethodPoll, "token.usage", "s1"), "req_1", true)
	poll.Event.ID = "poll"
	poll.Event.Category = "metric"
	merged := MergeReports("a", []Event{otlp, poll})
	if merged.Event.Action != "token.usage" || merged.Event.Category != "metric" {
		t.Fatalf("merged = %s/%s, want token.usage/metric", merged.Event.Action, merged.Event.Category)
	}
}

// The export names an OTel trace and the hook places the call in its session: the action stays in
// the session's trace once any report places it there.
func TestMergeReportsKeepsTheActionInItsSessionsTrace(t *testing.T) {
	otlp := withActionCall(actionEvent("claude_code", CollectionMethodOTLP, "command.executed", "s1"), "toolu_1")
	otlp.Event.ID = "otlp"
	otlp.Trace = &TraceInfo{ID: "0af7651916cd43dd8448eb211c80319c"}
	hook := withActionCall(actionEvent("claude_code", CollectionMethodHook, "command.executed", "s1"), "toolu_1")
	hook.Event.ID = "hook"
	for _, perm := range permutations([]Event{otlp, hook}) {
		if got := TraceProjectionID(MergeReports("a", perm)); got != "session:claude_code:s1" {
			t.Fatalf("trace = %s, want the session's", got)
		}
	}
}

// A failed edit: the hook says tool.failed, another path reports the file it was editing. The
// action keeps its phase and says it failed.
func TestOutcomeKeepsAnObservedFailure(t *testing.T) {
	failed := withActionCall(actionEvent("qwen_code", CollectionMethodHook, "tool.failed", "s1"), "call_1")
	failed.Event.ID = "failed"
	failed.Event.Fidelity = FidelityObserved
	modified := withActionCall(actionEvent("qwen_code", CollectionMethodPoll, "file.modified", "s1"), "call_1")
	modified.Event.ID = "modified"
	modified.Event.Fidelity = FidelityObserved
	modified.File = &FileInfo{Path: "/a.go"}
	views := Project([]Event{failed, modified})
	if len(views) != 1 || views[0].Outcome != OutcomeFailed || views[0].Event.Event.Action != "file.modified" {
		t.Fatalf("views = %d, outcome %q action %s, want one failed file.modified", len(views), views[0].Outcome, views[0].Event.Event.Action)
	}
	one, zero := 1, 0
	for name, tc := range map[string]struct {
		action string
		code   *int
		result interface{}
		want   string
	}{
		"nonzero exit": {"command.executed", &one, nil, OutcomeFailed},
		"zero exit":    {"command.executed", &zero, nil, OutcomeSucceeded},
		"invoked only": {"tool.invoked", nil, nil, ""},
		// A transcript's tool_use of an MCP call: running, or interrupted, not done.
		"mcp call only": {"mcp.tool_invoked", nil, nil, ""},
		"mcp result":    {"mcp.tool_invoked", nil, "42 rows", OutcomeSucceeded},
	} {
		e := withActionCall(actionEvent("claude_code", CollectionMethodHook, tc.action, "s1"), "toolu_1")
		if tc.code != nil {
			e.Command = &CommandInfo{Command: "make", ExitCode: tc.code}
		}
		e.GenAI.Tool.Call.Result = tc.result
		if got := Outcome(ActionKindToolCall, []Event{e}); got != tc.want {
			t.Fatalf("%s: outcome = %q, want %q", name, got, tc.want)
		}
	}
}

// Two reports with one identity but different bodies -- a record re-swept after a mapper change --
// merge to the same action in either order.
func TestMergeReportsPicksOneOfTwoBodiesOfAReport(t *testing.T) {
	a := withActionCall(actionEvent("claude_code", CollectionMethodPoll, "command.executed", "s1"), "toolu_1")
	a.Event.ID = "same"
	a.Command = &CommandInfo{Command: "ls", Output: "v1"}
	b := a
	b.Command = &CommandInfo{Command: "ls", Output: "v2 mapper"}
	other := withActionCall(actionEvent("claude_code", CollectionMethodHook, "command.executed", "s1"), "toolu_1")
	other.Event.ID = "hook"
	if x, y := mergedJSON(t, MergeReports("x", []Event{a, b, other})), mergedJSON(t, MergeReports("x", []Event{b, other, a})); x != y {
		t.Fatalf("order changed the action:\n%s\n%s", x, y)
	}
}

// The phases of a log are the lines that start a phase as a PhaseProjector places them one at a
// time, one for one, under their own event.ids, each with what the other paths' reports of it
// carried.
func TestProjectPhasesAreTheLinesThatStartAPhase(t *testing.T) {
	bash := claudeBashReports() // hook command.executed, otlp command.executed, pre-hook tool.invoked, poll tool.failed
	prompt := actionEvent("claude_code", CollectionMethodHook, "prompt.submitted", "s1")
	prompt.Event.ID = "prompt-hook"
	prompt.Prompt = &PromptInfo{ID: "p-1", Text: "run the tests"}
	exported := actionEvent("claude_code", CollectionMethodOTLP, "prompt.submitted", "s1")
	exported.Event.ID = "prompt-otlp"
	exported.Prompt = &PromptInfo{ID: "p-1"}
	exported.GenAI = &GenAIInfo{Conversation: &GenAIConversationInfo{ID: "conv"}}
	again := bash[1]
	again.Event.ID = "otlp-again"
	again.Timestamp = "2026-12-04T10:00:09.000000000Z"
	reply := actionEvent("claude_code", CollectionMethodHook, "agent.message", "s1")
	reply.Event.ID = "reply"
	log := []Event{exported, prompt, bash[2], bash[1], bash[0], bash[3], again, reply}

	projector := NewPhaseProjector(nil)
	var kept []string
	for _, e := range log {
		if !projector.Place(e).Repeat {
			kept = append(kept, e.Event.ID)
		}
	}
	phases := ProjectPhases(log)
	var got []string
	for _, p := range phases {
		got = append(got, p.Event.Event.ID)
	}
	if strings.Join(got, ",") != strings.Join(kept, ",") || len(got) != 6 {
		t.Fatalf("phases %v, the filter keeps %v; want the same six", got, kept)
	}
	if p := phases[0]; p.Event.Prompt.Text != "run the tests" || p.Event.GenAI == nil || len(p.Reports) != 2 {
		t.Fatalf("prompt phase = %+v, want the export's line with the hook's text", p.Event.Prompt)
	}
	if p := phases[2]; p.Event.Command.Output != "FAIL" || p.Event.Command.DurationMS != 812 || p.Outcome != OutcomeFailed || len(p.Reports) != 2 {
		t.Fatalf("command phase = %+v outcome %q, want the export's line with the hook's output, failed, and the same path's next line apart", p.Event.Command, p.Outcome)
	}
	if phases[0].ActionID == "" || phases[2].ActionID != phases[1].ActionID || phases[5].Kind != "" {
		t.Fatalf("actions = %q %q %q, want the prompt's, the call's for its phases, none for the reply", phases[0].ActionID, phases[2].ActionID, phases[5].Kind)
	}
}

func itoaAction(n int) string {
	data, _ := json.Marshal(n)
	return string(data)
}
