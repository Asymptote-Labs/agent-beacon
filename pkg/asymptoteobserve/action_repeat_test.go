package asymptoteobserve

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func repeatReport(harness, method, action, id, callID string) Event {
	e := withActionCall(actionEvent(harness, method, action, "s1"), callID)
	e.Event.ID = id
	return e
}

func repeatsOf(log []Event) []bool {
	projector := NewPhaseProjector(nil)
	out := make([]bool, len(log))
	for i, e := range log {
		out[i] = projector.Place(e).Repeat
	}
	return out
}

func sameRepeats(got, want []bool) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

// A line reader sees one report per phase of a call: the export's command.executed repeats the
// hook's, written under the same call-keyed event.id, while the invocation is another report.
func TestRepeatFilterSkipsAnotherPathsReportOfOnePhase(t *testing.T) {
	log := []Event{
		repeatReport("claude_code", CollectionMethodHook, "tool.invoked", "e-invoked", "toolu_1"),
		repeatReport("claude_code", CollectionMethodHook, "command.executed", "e-executed", "toolu_1"),
		repeatReport("claude_code", CollectionMethodOTLP, "command.executed", "e-executed", "toolu_1"),
		repeatReport("claude_code", CollectionMethodHook, "command.executed", "e-other", "toolu_2"),
	}
	if got, want := repeatsOf(log), []bool{false, false, true, false}; !sameRepeats(got, want) {
		t.Fatalf("repeats = %v, want %v", got, want)
	}
}

// Codex's hook writes the grant it assumed when it let a call run, and its export the decision it
// observed: one approval phase, reported twice. Oh My Pi reuses call ids, so its approvals of two
// calls under one id cannot be told apart and are never compared.
func TestRepeatFilterComparesApprovals(t *testing.T) {
	log := []Event{
		repeatReport("codex_cli", CollectionMethodHook, "approval.allowed", "e-hook", "call_1"),
		repeatReport("codex_cli", CollectionMethodOTLP, "approval.allowed", "e-otlp", "call_1"),
		repeatReport("codex_cli", CollectionMethodOTLP, "approval.requested", "e-req", "call_1"),
		repeatReport("omp", CollectionMethodPlugin, "approval.allowed", "o-1", "read_12"),
		repeatReport("omp", CollectionMethodHook, "approval.allowed", "o-2", "read_12"),
	}
	if got, want := repeatsOf(log), []bool{false, true, false, false, false}; !sameRepeats(got, want) {
		t.Fatalf("repeats = %v, want %v", got, want)
	}
}

// Devin reuses read_12 for two reads of one file, so both calls' reports carry one event.id. The
// second call is not a repeat; the store's report of either call is.
func TestRepeatFilterKeepsTheNextCallOfAReusedID(t *testing.T) {
	report := func(method, action string) Event {
		return repeatReport("devin-cli", method, action, "e-"+action, "read_12")
	}
	log := []Event{
		report(CollectionMethodHook, "tool.invoked"), report(CollectionMethodHook, "file.read"),
		report(CollectionMethodHook, "tool.invoked"), report(CollectionMethodHook, "file.read"),
		report(CollectionMethodPoll, "tool.invoked"), report(CollectionMethodPoll, "file.read"),
		report(CollectionMethodPoll, "tool.invoked"), report(CollectionMethodPoll, "file.read"),
	}
	if got, want := repeatsOf(log), []bool{false, false, false, false, true, true, true, true}; !sameRepeats(got, want) {
		t.Fatalf("repeats = %v, want %v", got, want)
	}
}

// A session sync names its lines by their place in the transcript, not by the call, so the hook's
// and the sync's report of one phase carry different event.ids and are still one report.
func TestRepeatFilterSkipsAnotherPathsReportUnderItsOwnEventID(t *testing.T) {
	log := []Event{
		repeatReport("claude_code", CollectionMethodHook, "command.executed", "e-hook", "toolu_1"),
		repeatReport("claude_code", CollectionMethodPoll, "command.executed", "e-sync", "toolu_1"),
	}
	if got, want := repeatsOf(log), []bool{false, true}; !sameRepeats(got, want) {
		t.Fatalf("repeats = %v, want %v", got, want)
	}
}

// One call that wrote two files is a report per file on each path: only another path's report of
// the same file repeats, and a path's own second report of a phase is a report of its own.
func TestRepeatFilterComparesEachFileAndPathApart(t *testing.T) {
	file := func(method, path string) Event {
		e := repeatReport("codex_cli", method, "file.modified", "e-"+method+path, "call_1")
		e.File = &FileInfo{Path: path}
		return e
	}
	log := []Event{
		file(CollectionMethodHook, "/a.go"), file(CollectionMethodHook, "/b.go"),
		file(CollectionMethodPoll, "/a.go"), file(CollectionMethodPoll, "/b.go"),
		file(CollectionMethodHook, "/a.go"),
	}
	if got, want := repeatsOf(log), []bool{false, false, true, true, false}; !sameRepeats(got, want) {
		t.Fatalf("repeats = %v, want %v", got, want)
	}
}

// A fork's copy of a call is the original's action, marked a replay, in another session: a reader
// lists it in the fork, as the fork's transcript holds it.
func TestRepeatFilterKeepsAForksCopy(t *testing.T) {
	original := repeatReport("claude_code", CollectionMethodPoll, "command.executed", "e-1", "toolu_1")
	copied := repeatReport("claude_code", CollectionMethodPoll, "command.executed", "e-1", "toolu_1")
	copied.Session = &SessionInfo{ID: "fork"}
	StampReplay(&copied, "s1")
	hook := repeatReport("claude_code", CollectionMethodHook, "command.executed", "e-2", "toolu_1")
	if got, want := repeatsOf([]Event{original, copied, hook}), []bool{false, false, true}; !sameRepeats(got, want) {
		t.Fatalf("repeats = %v, want %v", got, want)
	}
}

// A runtime whose call ids name nothing has no action to compare by, so every report it wrote is
// listed, as the projection counts it.
func TestRepeatFilterListsEveryReportOfAnUntrustedRuntime(t *testing.T) {
	log := []Event{
		repeatReport("vscode_copilot", CollectionMethodHook, "command.executed", "e-1", "call_0"),
		repeatReport("vscode_copilot", CollectionMethodOTLP, "command.executed", "e-1", "call_0"),
	}
	if got, want := repeatsOf(log), []bool{false, false}; !sameRepeats(got, want) {
		t.Fatalf("repeats = %v, want %v", got, want)
	}
	if views := Project(log); len(views) != 2 {
		t.Fatalf("projection counts %d actions, want 2", len(views))
	}
}

// The stamped action.id is what forwarders compare on; for a runtime that reuses call ids it would
// name every call of the id as one, so none is written and readers follow the log instead.
func TestStampActionLeavesReusedCallIDsUnnamed(t *testing.T) {
	reused := withActionCall(actionEvent("omp", CollectionMethodPlugin, "command.executed", "s1"), "call_1")
	StampAction(&reused)
	if reused.Action != nil {
		t.Fatalf("omp call stamped %+v, want none", reused.Action)
	}
	unique := withActionCall(actionEvent("claude_code", CollectionMethodHook, "command.executed", "s1"), "toolu_1")
	StampAction(&unique)
	if unique.Action == nil || unique.Action.Kind != ActionKindToolCall {
		t.Fatalf("claude call stamped %+v, want a tool_call", unique.Action)
	}
}

// A uid names one call of a reused id (Oh My Pi's extension mints one per call): its reports are
// one action of their own without counting, the writer stamps it, and two calls of one id on one
// file get event.ids of their own. A report without a uid -- from before the extension sent one,
// or after it lost the call -- is still counted, apart from the named calls.
func TestAUIDNamesOneCallOfAReusedID(t *testing.T) {
	report := func(action, uid, id string) Event {
		e := withActionCall(actionEvent("omp", CollectionMethodPlugin, action, "s1"), "read_12")
		e.GenAI.Tool.Call.UID = uid
		e.Event.ID = id
		if action == "file.read" {
			e.File = &FileInfo{Path: "/a.go"}
		}
		return e
	}
	log := []Event{
		report("tool.invoked", "u1", "i1"), report("file.read", "u1", "r1"),
		report("tool.invoked", "u2", "i2"), report("file.read", "u2", "r2"),
		report("tool.invoked", "", "i3"), report("file.read", "", "r3"),
	}
	views := Project(log)
	if len(views) != 3 {
		t.Fatalf("%d actions, want the two named calls and the counted one", len(views))
	}
	for i, want := range []string{"i1+r1", "i2+r2", "i3+r3"} {
		var ids []string
		for _, r := range views[i].Reports {
			ids = append(ids, r.Event.ID)
		}
		if got := strings.Join(ids, "+"); got != want {
			t.Fatalf("action %d holds %s, want %s", i+1, got, want)
		}
	}
	if views[0].ID == views[1].ID || views[1].ID == views[2].ID {
		t.Fatalf("calls share an action: %s %s %s", views[0].ID, views[1].ID, views[2].ID)
	}
	for _, phase := range ProjectPhases(log) {
		if phase.Call != 1 {
			t.Fatalf("phase %s is call %d, want every call the first of its name", phase.ID, phase.Call)
		}
	}
	named := report("file.read", "u1", "")
	StampAction(&named)
	if named.Action == nil || named.Action.ID != views[0].ID {
		t.Fatalf("a call its uid names is stamped %+v, want %s", named.Action, views[0].ID)
	}
	if EventID(report("file.read", "u1", "")) == EventID(report("file.read", "u2", "")) {
		t.Fatal("two calls of one id on one file share an event.id")
	}
}

// Approvals under a reused call id were never compared, since the id names every call's approval;
// an approval's own id (Oh My Pi's approvalId, Kimi's permission id) names one, so each approval is
// an action of its own and another report of it repeats. A runtime whose contract does not trust a
// uid ignores one.
func TestAUIDNamesOneApprovalOfAReusedID(t *testing.T) {
	approval := func(harness, method, action, uid string) Event {
		e := withActionCall(actionEvent(harness, method, action, "s1"), "call_1")
		e.GenAI.Tool.Call.UID = uid
		return e
	}
	log := []Event{
		approval("omp", CollectionMethodPlugin, "approval.requested", "ap1"),
		approval("omp", CollectionMethodHook, "approval.requested", "ap1"),
		approval("omp", CollectionMethodPlugin, "approval.denied", "ap1"),
		approval("omp", CollectionMethodPlugin, "approval.requested", "ap2"),
		approval("omp", CollectionMethodPlugin, "approval.allowed", "ap2"),
	}
	if got, want := repeatsOf(log), []bool{false, true, false, false, false}; !sameRepeats(got, want) {
		t.Fatalf("repeats = %v, want %v", got, want)
	}
	if views := Project(log); len(views) != 2 {
		t.Fatalf("%d approval actions, want one per approval", len(views))
	}
	hermes := approval("hermes", CollectionMethodHook, "approval.requested", "ap1")
	plain := approval("hermes", CollectionMethodHook, "approval.requested", "")
	if a, b := ActionOf(hermes), ActionOf(plain); a == nil || b == nil || a.ID != b.ID {
		t.Fatalf("an untrusted uid changed the action: %+v vs %+v", a, b)
	}
}

// The grouper and the trace builder read a report's phase through one rule (toolReport); the two
// field readers must agree, or one call is two actions to one and one message to the other.
func TestToolReportPhaseAgreesWithTheTraceBuilder(t *testing.T) {
	exit := 0
	withResult := withActionCall(actionEvent("omp", CollectionMethodPlugin, "tool.invoked", "s1"), "c")
	withResult.GenAI.Tool.Call.Result = "ok"
	withOutput := actionEvent("omp", CollectionMethodHook, "tool.invoked", "s1")
	withOutput.Command = &CommandInfo{Output: "done"}
	withExit := actionEvent("omp", CollectionMethodHook, "command.invoked", "s1")
	withExit.Command = &CommandInfo{ExitCode: &exit}
	failed := actionEvent("omp", CollectionMethodHook, "tool.invoked", "s1")
	failed.Error = &ErrorInfo{Type: "timeout"}
	edit := actionEvent("omp", CollectionMethodHook, "file.modified", "s1")
	edit.File = &FileInfo{Path: "/a.go", Diff: "+x"}
	mcpResult := withActionCall(actionEvent("omp", CollectionMethodPlugin, "mcp.tool_invoked", "s1"), "c")
	mcpResult.GenAI.Tool.Call.Result = "rows"
	for name, e := range map[string]Event{
		"pre-tool":         actionEvent("omp", CollectionMethodHook, "tool.invoked", "s1"),
		"post with result": withResult, "post with output": withOutput, "post with exit": withExit, "failed": failed,
		"tool.failed action": actionEvent("omp", CollectionMethodHook, "tool.failed", "s1"),
		"mcp tool_use":       actionEvent("omp", CollectionMethodPoll, "mcp.tool_invoked", "s1"),
		"mcp result":         mcpResult, "edit with diff": edit,
		"command result": actionEvent("omp", CollectionMethodHook, "command.executed", "s1"),
		"mcp call":       actionEvent("omp", CollectionMethodGateway, "mcp.tool_call", "s1"),
	} {
		event, trace := toolReportOf(e), traceToolReport(TraceEventFromEvent(e, "", 1))
		if event.invocation() != trace.invocation() || event.completion() != trace.completion() {
			t.Errorf("%s: event reads invocation=%v completion=%v, trace reads invocation=%v completion=%v",
				name, event.invocation(), event.completion(), trace.invocation(), trace.completion())
		}
	}
}

// Devin's store writes an MCP call's tool_use as mcp.tool_invoked and its result as tool.completed,
// under an id the next call reuses: each pair is one call, and the hook's reports join them.
func TestProjectPairsATranscriptsMCPToolUseWithItsResult(t *testing.T) {
	report := func(method, action string, result bool) Event {
		e := withActionCall(actionEvent("devin-cli", method, action, "s1"), "mcp_3")
		if result {
			e.GenAI.Tool.Call.Result = "ok"
		}
		return e
	}
	var log []Event
	for range 2 {
		log = append(log, report(CollectionMethodPoll, "mcp.tool_invoked", false), report(CollectionMethodPoll, "tool.completed", true))
	}
	for range 2 {
		log = append(log, report(CollectionMethodHook, "tool.invoked", false), report(CollectionMethodHook, "mcp.tool_invoked", true))
	}
	views := Project(log)
	if len(views) != 2 {
		t.Fatalf("projection counts %d actions, want 2", len(views))
	}
	for _, v := range views {
		if len(v.Reports) != 4 {
			t.Fatalf("action %s has %d reports, want 4 (two per path)", v.ID, len(v.Reports))
		}
	}
}

// A transcript writes an MCP call's tool_use under the action the hook writes its result with;
// the hook's result is not a repeat of the transcript's invocation.
func TestRepeatFilterKeepsAResultUnderTheInvocationsAction(t *testing.T) {
	toolUse := repeatReport("claude_code", CollectionMethodPoll, "mcp.tool_invoked", "e-use", "toolu_9")
	result := repeatReport("claude_code", CollectionMethodHook, "mcp.tool_invoked", "e-post", "toolu_9")
	result.GenAI.Tool.Call.Result = "rows"
	pre := repeatReport("claude_code", CollectionMethodHook, "tool.invoked", "e-pre", "toolu_9")
	otlpPre := repeatReport("claude_code", CollectionMethodOTLP, "tool.invoked", "e-otlp", "toolu_9")
	if got, want := repeatsOf([]Event{pre, toolUse, result, otlpPre}), []bool{false, false, false, true}; !sameRepeats(got, want) {
		t.Fatalf("repeats = %v, want %v", got, want)
	}
}

// A Claude Code prompt reaches the log from its hook, its export and its transcript under one
// prompt id: readers list it once. A fork's copy is listed in the fork. Codex's turn ids name no
// prompt, so its reports are compared by their text instead (TestRepeatFilterComparesCodexPromptsByText).
func TestRepeatFilterListsAPromptOnceAcrossPaths(t *testing.T) {
	prompt := func(harness, method, session, id string) Event {
		e := actionEvent(harness, method, "prompt.submitted", session)
		e.Prompt = &PromptInfo{ID: id, Text: "fix it"}
		return e
	}
	copied := prompt("claude_code", CollectionMethodPoll, "fork", "p-1")
	StampReplay(&copied, "s1")
	log := []Event{
		prompt("claude_code", CollectionMethodHook, "s1", "p-1"),
		prompt("claude_code", CollectionMethodOTLP, "s1", "p-1"),
		prompt("claude_code", CollectionMethodPoll, "s1", "p-1"),
		copied,
		prompt("claude_code", CollectionMethodHook, "s1", "p-2"),
		prompt("codex_cli", CollectionMethodHook, "s1", "turn-1"),
		prompt("codex_cli", CollectionMethodOTLP, "s1", "turn-1"),
	}
	if got, want := repeatsOf(log), []bool{false, true, true, false, false, false, true}; !sameRepeats(got, want) {
		t.Fatalf("repeats = %v, want %v", got, want)
	}
}

// codexPrompt is a Codex prompt.submitted of text in session s1 as a path reports it, submitted at
// second of a fixed minute: Codex's export (event.timestamp) and its session file stamp a prompt
// with the same millisecond.
func codexPrompt(method, text string, second float64) Event {
	e := actionEvent("codex_cli", method, "prompt.submitted", "s1")
	e.Prompt = &PromptInfo{Text: text}
	e.Timestamp = time.Date(2026, 12, 21, 17, 35, 0, 0, time.UTC).Add(time.Duration(math.Round(second*1000)) * time.Millisecond).Format(time.RFC3339Nano)
	return e
}

// Codex names a prompt by nothing its paths share: its export carries no turn id, and a turn id is
// not one prompt's. What they share is the text the person typed and the millisecond Codex accepted
// it, so a session sync's report of a prompt repeats the export's of the same text and time in the
// session, white space aside, whichever surface of Codex reported it, however the two spell the
// time. A prompt the export redacted, another prompt, another session's prompt, and the same text at
// another time are reports of their own.
func TestRepeatFilterComparesCodexPromptsByTextAndTime(t *testing.T) {
	desktop := codexPrompt(CollectionMethodPoll, "  list the\nfiles ", 28.274)
	desktop.Harness.Name = "codex_desktop"
	desktop.Prompt.ID = "turn-1"
	desktop.Timestamp = "2026-12-21T17:35:28.274000000Z"
	otherSession := codexPrompt(CollectionMethodPoll, "list the files", 28.274)
	otherSession.Session.ID = "s2"
	log := []Event{
		codexPrompt(CollectionMethodOTLP, "list the files", 28.274),
		desktop,
		codexPrompt(CollectionMethodOTLP, "[REDACTED]", 32.688),
		codexPrompt(CollectionMethodPoll, "delete the build directory", 32.688),
		otherSession,
		codexPrompt(CollectionMethodPoll, "list the files", 41.669),
	}
	if got, want := repeatsOf(log), []bool{false, true, false, false, false, false}; !sameRepeats(got, want) {
		t.Fatalf("repeats = %v, want %v", got, want)
	}
}

// A session can repeat a prompt ("yes"). Each report repeats only the other path's report of the
// same moment, so when the export missed one of two, the sync's report of that one is kept, in
// whichever order the reports reach the log.
func TestRepeatFilterTellsCodexPromptsWithTheSameTextApartByTime(t *testing.T) {
	yes := func(method string, second float64) Event { return codexPrompt(method, "yes", second) }
	for name, tc := range map[string]struct {
		log  []Event
		want []bool
	}{
		"export missed the first":  {[]Event{yes(CollectionMethodOTLP, 37.616), yes(CollectionMethodPoll, 32.688), yes(CollectionMethodPoll, 37.616)}, []bool{false, false, true}},
		"export missed the second": {[]Event{yes(CollectionMethodOTLP, 32.688), yes(CollectionMethodPoll, 32.688), yes(CollectionMethodPoll, 37.616)}, []bool{false, true, false}},
		"both sent both":           {[]Event{yes(CollectionMethodOTLP, 32.688), yes(CollectionMethodOTLP, 37.616), yes(CollectionMethodPoll, 32.688), yes(CollectionMethodPoll, 37.616)}, []bool{false, false, true, true}},
		"sync first":               {[]Event{yes(CollectionMethodPoll, 32.688), yes(CollectionMethodPoll, 37.616), yes(CollectionMethodOTLP, 37.616)}, []bool{false, false, true}},
	} {
		if got := repeatsOf(tc.log); !sameRepeats(got, tc.want) {
			t.Errorf("%s: repeats = %v, want %v", name, got, tc.want)
		}
	}
}

// The tail a writer compares a line with starts mid-session. A prompt repeated after the export's
// first report of it fell out of the tail, while the sync's copy of that first one is still in it,
// is no repeat of that copy: the two were submitted at different times. Its own copy, which a
// later sync writes, is.
func TestScreenEndpointLineKeepsACodexPromptWhoseTwinLeftTheTail(t *testing.T) {
	path := filepath.Join(t.TempDir(), "runtime.jsonl")
	var log bytes.Buffer
	log.Write(screenedLine(t, codexPrompt(CollectionMethodOTLP, "continue", 10)))
	filler := screenedLine(t, actionEvent("codex_cli", CollectionMethodOTLP, "session.status", "s1"))
	for log.Len() <= 2*endpointDedupeTailBytes {
		log.Write(filler)
	}
	log.Write(screenedLine(t, codexPrompt(CollectionMethodPoll, "continue", 10)))
	if err := os.WriteFile(path, log.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	second, _ := ScreenEndpointLine(path, screenedLine(t, codexPrompt(CollectionMethodOTLP, "continue", 50)), EndpointDuplicateWindow)
	if bytes.Contains(second, []byte(`"repeat":true`)) {
		t.Fatal("marked the export's second prompt a repeat of the sync's copy of the first")
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(second); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if line, _ := ScreenEndpointLine(path, screenedLine(t, codexPrompt(CollectionMethodPoll, "continue", 50)), EndpointDuplicateWindow); !bytes.Contains(line, []byte(`"repeat":true`)) {
		t.Fatal("the sync's copy of the second prompt is not a repeat of the export's")
	}
}

// The whole log pairs a reused call id's calls by their count on each path, and a reply with a
// Stop reply by its text, which an earlier turn's Stop reply can share. One report a path missed
// makes either pair the wrong reports, and a forwarder would drop a report nothing else sent, so
// LogRepeats leaves both to the tail check, as before; the filter itself still joins them.
func TestLogRepeatsLeavesCountedCallsAndTextRepliesToTheTail(t *testing.T) {
	read := func(method string) Event {
		e := withActionCall(actionEvent("devin-cli", method, "file.read", "s1"), "read_12")
		e.File = &FileInfo{Path: "/repo/main.go"}
		return e
	}
	stop := turnReply(CollectionMethodHook, "", "Done.")
	intermediate := turnReply(CollectionMethodPoll, "req_9", "Done.")
	if got := repeatsOf([]Event{read(CollectionMethodHook), read(CollectionMethodPoll)}); !got[1] {
		t.Fatal("the filter does not join the two reads; the test asserts nothing")
	}
	if got := repeatsOf([]Event{stop, intermediate}); !got[1] {
		t.Fatal("the filter does not join the replies; the test asserts nothing")
	}

	repeats := NewLogRepeats()
	for _, e := range []Event{read(CollectionMethodHook), stop} {
		repeats.Read(screenedLine(t, e))
	}
	if repeats.Repeats(read(CollectionMethodPoll)) {
		t.Error("marked a sync's call of a reused call id by its count across the whole log")
	}
	if repeats.Repeats(intermediate) {
		t.Error("marked a sync's reply by an earlier Stop reply's text across the whole log")
	}
}

// A session sync writes its runtime's store long after the live paths reported the same prompts,
// past the tail ScreenEndpointLine reads. LogRepeats reads the whole log first, so the sync's report
// of a prompt the export reported in an older part of the log is still a repeat, and its report of
// a prompt nothing else reported is not.
func TestLogRepeatsComparesWithTheWholeLog(t *testing.T) {
	prompt := func(method, text string) Event { return codexPrompt(method, text, 28.274) }
	path := filepath.Join(t.TempDir(), "runtime.jsonl")
	var log bytes.Buffer
	log.Write(screenedLine(t, prompt(CollectionMethodOTLP, "list the files")))
	filler := screenedLine(t, actionEvent("codex_cli", CollectionMethodOTLP, "session.status", "s1"))
	for log.Len() <= 2*endpointDedupeTailBytes {
		log.Write(filler)
	}
	if err := os.WriteFile(path, log.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	synced := screenedLine(t, prompt(CollectionMethodPoll, "list the files"))
	if line, _ := ScreenEndpointLine(path, synced, EndpointDuplicateWindow); bytes.Contains(line, []byte(`"repeat":true`)) {
		t.Fatal("the tail check already marks the sync's report; the export's lies too close to the end to test the whole log")
	}

	repeats := NewLogRepeats()
	for _, line := range bytes.Split(log.Bytes(), []byte{'\n'}) {
		repeats.Read(line)
	}
	if !repeats.Repeats(prompt(CollectionMethodPoll, "list the files")) {
		t.Fatal("the sync's report of the exported prompt is not a repeat")
	}
	if repeats.Repeats(prompt(CollectionMethodPoll, "a prompt only the sync saw")) {
		t.Fatal("the sync's report of a prompt nothing else reported is a repeat")
	}
}

// A reader that sends a marked line without the report it repeats unmarks it, and gets back the
// line its writer would have written unmarked, its content-keyed event.id included, whether the
// line was written whole or cut to fit (sorted keys), and whatever member of the event block its id
// was. A line without the mark is left alone.
func TestUnmarkRepeatGivesBackTheUnmarkedLine(t *testing.T) {
	prompt := codexPrompt(CollectionMethodPoll, "list the files", 28.274)
	long := codexPrompt(CollectionMethodPoll, strings.Repeat("list the files ", 12000), 28.274)
	idLast := []byte(`{"timestamp":"2026-12-21T17:35:28.274Z","event":{"action":"prompt.submitted","id":"x"},"harness":{"name":"codex_cli","collection_method":"poll"}}` + "\n")
	for name, line := range map[string][]byte{
		"whole":       screenedLine(t, prompt),
		"cut to fit":  screenedLine(t, long),
		"id the last": idLast,
	} {
		marked, ok := markRepeat(line)
		if !ok {
			t.Fatalf("%s: cannot mark the line", name)
		}
		unmarked, ok := UnmarkRepeat(marked)
		if !ok || !bytes.Equal(unmarked, line) {
			t.Fatalf("%s: unmarked line\n%s\nwant\n%s", name, unmarked, line)
		}
		if _, ok := UnmarkRepeat(line); ok {
			t.Fatalf("%s: unmarked a line with no mark", name)
		}
	}
}

// screenedLine is event as a writer encodes it: its action stamped (PrepareEventForWrite) and
// event.id stamped by FitEventLine.
func screenedLine(t *testing.T, event Event) []byte {
	t.Helper()
	StampAction(&event)
	data, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	line, err := FitEventLine(data, DefaultMaxEventBytes, func(id string) ([]byte, error) {
		event.Event.ID = id
		return json.Marshal(event)
	})
	if err != nil {
		t.Fatal(err)
	}
	return append(line, '\n')
}

// Writers mark another path's repeat as it is appended, so a forwarder drops it without state:
// the export's and the transcript's report of a prompt, the store's report of each call of a
// reused Devin id, Codex's export of the grant its hook wrote, and nothing else. A marked line is
// the line its writer encodes with event.repeat set, its content-keyed event.id derived again over
// it -- also when the line was cut to fit, which sorts its keys.
func TestScreenEndpointLineMarksAnotherPathsRepeat(t *testing.T) {
	prompt := func(method string) Event {
		e := actionEvent("claude_code", method, "prompt.submitted", "s1")
		e.Prompt = &PromptInfo{ID: "p-1", Text: "fix it"}
		return e
	}
	long := func(method string) Event {
		e := prompt(method)
		e.Prompt = &PromptInfo{ID: "p-2", Text: strings.Repeat("fix it ", 12000)}
		return e
	}
	read := func(method string) Event {
		e := withActionCall(actionEvent("devin-cli", method, "file.read", "s1"), "read_12")
		e.File = &FileInfo{Path: "/repo/main.go"}
		return e
	}
	grant := func(method string) Event {
		return withActionCall(actionEvent("codex_cli", method, "approval.allowed", "s1"), "call_1")
	}
	log := []Event{
		prompt(CollectionMethodHook), prompt(CollectionMethodOTLP), prompt(CollectionMethodPoll),
		read(CollectionMethodHook), read(CollectionMethodHook),
		read(CollectionMethodPoll), read(CollectionMethodPoll),
		long(CollectionMethodHook), long(CollectionMethodOTLP),
		grant(CollectionMethodHook), grant(CollectionMethodOTLP),
	}
	path := filepath.Join(t.TempDir(), "runtime.jsonl")
	var got []bool
	for i, event := range log {
		event.Timestamp = fmt.Sprintf("2026-05-01T10:00:%02dZ", i)
		line, written := ScreenEndpointLine(path, screenedLine(t, event), EndpointDuplicateWindow)
		if !written {
			t.Fatalf("line %d was dropped as a duplicate", i)
		}
		var decoded Event
		if err := json.Unmarshal(line, &decoded); err != nil {
			t.Fatal(err)
		}
		got = append(got, decoded.Event.Repeat)
		if decoded.Event.Repeat {
			event.Event.Repeat = true
			if want := screenedLine(t, event); !bytes.Equal(line, want) {
				t.Fatalf("line %d marked as\n%s\nwant the writer's own encoding\n%s", i, line, want)
			}
		}
		f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		_, err = f.Write(line)
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
	}
	if want := []bool{false, true, true, false, false, true, true, false, true, false, true}; !sameRepeats(got, want) {
		t.Fatalf("marked = %v, want %v", got, want)
	}
}

// A phase whose action id is not scoped by session (model_request, reply) has the same phase id
// whether the whole log is projected or one session is projected for `scan --history`.
func TestPhaseIDsForSessionIndependentActionsAreStablePerSession(t *testing.T) {
	request := func(session string) Event {
		e := withRequest(actionEvent("pi_cli", CollectionMethodPoll, "token.usage", session), "msg_1", true)
		StampAction(&e)
		return e
	}
	all := ProjectPhases([]Event{request("s1"), request("s2")})
	s2Only := ProjectPhases([]Event{request("s2")})
	if len(all) != 2 || len(s2Only) != 1 || all[1].ID != s2Only[0].ID {
		t.Fatalf("whole-log phases = %+v, s2 only = %+v; want the s2 phase id stable", all, s2Only)
	}
}

// A model request reported live and by session sync is one phase and one forwarded report: the
// plugin's agent.response.completed and the poll sync's token.usage are the same model request
// when they carry the same response id.
func TestModelRequestReportsAreOnePhase(t *testing.T) {
	request := func(method, action string) Event {
		e := withRequest(actionEvent("pi_cli", method, action, "s1"), "msg_1", true)
		StampAction(&e)
		return e
	}
	log := []Event{request(CollectionMethodPlugin, "agent.response.completed"), request(CollectionMethodPoll, "token.usage")}
	if phases := ProjectPhases(log); len(phases) != 1 || phases[0].Kind != ActionKindModelRequest || len(phases[0].Reports) != 2 {
		t.Fatalf("phases = %+v, want one model request phase with two reports", phases)
	}
	if got, want := screenEach(t, log), []bool{false, true}; !sameRepeats(got, want) {
		t.Fatalf("marked = %v, want %v", got, want)
	}
}

// The export's and the transcript's report of one request's reply are one reply, so the writer
// marks whichever comes second; another request's reply, and the Stop hook's, which names no
// request, are not repeats.
func TestScreenEndpointLineMarksAnotherPathsReplyRepeat(t *testing.T) {
	reply := func(method, request string) Event {
		e := actionEvent("claude_code", method, "agent.message", "s1")
		if request != "" {
			e = withRequest(e, request, false)
		}
		return e
	}
	got := screenEach(t, []Event{
		reply(CollectionMethodOTLP, "req_1"), reply(CollectionMethodPoll, "req_1"),
		reply(CollectionMethodPoll, "req_2"), reply(CollectionMethodHook, ""),
	})
	if want := []bool{false, true, false, false}; !sameRepeats(got, want) {
		t.Fatalf("marked = %v, want %v", got, want)
	}
}

// turnReply is a Claude Code reply as its writer stamps it: the export's or the transcript's under
// its request, or the Stop hook's under none.
func turnReply(method, request, text string) Event {
	e := actionEvent("claude_code", method, "agent.message", "s1")
	e.GenAI = &GenAIInfo{Output: &GenAIOutputInfo{Messages: TextOutputMessages(text)}}
	if request != "" {
		e.GenAI.Response = &GenAIResponseInfo{ID: request}
	}
	StampAction(&e)
	return e
}

// The Stop hook reports the turn's last reply again, under no request, and usually before the
// export flushes it, long before the transcript is synced. In either order it is one phase with
// the reply its request names, joined by its text whatever white space each path joined blocks
// with; a Stop reply that says something else is a phase of its own.
func TestAStopReplyJoinsTheReplyItRepeats(t *testing.T) {
	stop := turnReply(CollectionMethodHook, "", "All done. The build passes.")
	export := turnReply(CollectionMethodOTLP, "req_1", "All done. The build passes.")
	transcript := turnReply(CollectionMethodPoll, "req_1", "All done.\nThe build passes.")
	for name, log := range map[string][]Event{
		"stop first":   {stop, export, transcript},
		"export first": {export, stop, transcript},
		"stop last":    {export, transcript, stop},
	} {
		if phases := ProjectPhases(log); len(phases) != 1 || len(phases[0].Reports) != 3 {
			t.Errorf("%s: %d phases, want the three reports in one", name, len(phases))
		}
	}
	other := turnReply(CollectionMethodHook, "", "Something else.")
	if phases := ProjectPhases([]Event{export, other}); len(phases) != 2 {
		t.Errorf("a Stop reply with other text joined: %d phases, want 2", len(phases))
	}
	// The writer marks the later path's report whichever came first, so a forwarder sends one.
	if got, want := screenEach(t, []Event{stop, export, transcript}), []bool{false, true, true}; !sameRepeats(got, want) {
		t.Errorf("stop first: marked = %v, want %v", got, want)
	}
	if got, want := screenEach(t, []Event{export, stop}), []bool{false, true}; !sameRepeats(got, want) {
		t.Errorf("export first: marked = %v, want %v", got, want)
	}
}

// screenEach appends each event to a new log as a writer does (ScreenEndpointLine), a second apart,
// and returns which it marked a repeat.
func screenEach(t *testing.T, log []Event) []bool {
	t.Helper()
	log = slices.Clone(log)
	for i := range log {
		log[i].Timestamp = fmt.Sprintf("2026-05-01T10:00:%02dZ", i)
	}
	return screenLog(t, log)
}

// screenLog is screenEach for events that carry times of their own.
func screenLog(t *testing.T, log []Event) []bool {
	t.Helper()
	path := filepath.Join(t.TempDir(), "runtime.jsonl")
	var got []bool
	for i, event := range log {
		line, written := ScreenEndpointLine(path, screenedLine(t, event), EndpointDuplicateWindow)
		if !written {
			t.Fatalf("line %d was dropped as a duplicate", i)
		}
		var decoded Event
		if err := json.Unmarshal(line, &decoded); err != nil {
			t.Fatal(err)
		}
		got = append(got, decoded.Event.Repeat)
		f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		_, err = f.Write(line)
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
	}
	return got
}

// textPrompt is one path's report of a prompt, made second seconds into the session.
func textPrompt(harness, method, id, text string, second float64) Event {
	event := Event{Event: EventInfo{Action: "prompt.submitted", Category: "session"}, Session: &SessionInfo{ID: "s1"},
		Harness: HarnessInfo{Name: harness, CollectionMethod: method}, Prompt: &PromptInfo{ID: id, Text: text},
		Timestamp: FormatTimestamp(time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC).Add(time.Duration(second * float64(time.Second))))}
	StampAction(&event)
	return event
}

// A synced prompt repeats the hook's report of it though no id names both, and only that one: two
// prompts of one text stay two, and a prompt only one path saw is kept.
func TestRepeatFilterPairsPromptsByTheirText(t *testing.T) {
	const hook, poll, otlp = CollectionMethodHook, CollectionMethodPoll, CollectionMethodOTLP
	const cursor, vscode, copilot = HarnessCursor, HarnessVSCodeCopilot, HarnessCopilotCLI
	for name, tc := range map[string]struct {
		log  []Event
		want []bool
	}{
		"cursor, synced 35 minutes later": {
			[]Event{textPrompt(cursor, hook, "g1", "fix the bug", 0), textPrompt(cursor, poll, "", " fix  the bug\n", 35*60)},
			[]bool{false, true}},
		"cursor, a session store written past its lag": {
			[]Event{textPrompt(cursor, hook, "g1", "yes", 0), textPrompt(cursor, poll, "", "yes", 3*3600)},
			[]bool{false, false}},
		"cursor, one text twice": {
			[]Event{textPrompt(cursor, hook, "g1", "yes", 0), textPrompt(cursor, hook, "g2", "yes", 60),
				textPrompt(cursor, poll, "", "yes", 600), textPrompt(cursor, poll, "", "yes", 600), textPrompt(cursor, poll, "", "yes", 600)},
			[]bool{false, false, true, true, false}},
		"cursor, a new prompt after an earlier one was synced": {
			[]Event{textPrompt(cursor, poll, "", "continue", 0), textPrompt(cursor, hook, "g2", "continue", 60)},
			[]bool{false, false}},
		"vscode, hook then store": {
			[]Event{textPrompt(vscode, hook, "", "explain", 1), textPrompt(vscode, poll, "i1", "explain", 0.9)},
			[]bool{false, true}},
		"vscode, store then hook": {
			[]Event{textPrompt(vscode, poll, "i1", "explain", 0.9), textPrompt(vscode, hook, "", "explain", 1)},
			[]bool{false, true}},
		"vscode, the hook missed the first of two": {
			[]Event{textPrompt(vscode, hook, "", "yes", 600), textPrompt(vscode, poll, "i1", "yes", 0), textPrompt(vscode, poll, "i2", "yes", 600)},
			[]bool{false, false, true}},
		"vscode, other text": {
			[]Event{textPrompt(vscode, hook, "", "explain", 0), textPrompt(vscode, poll, "i1", "explain this", 0)},
			[]bool{false, false}},
		"copilot, three paths": {
			[]Event{textPrompt(copilot, hook, "", "hi", 0), textPrompt(copilot, otlp, "i1", "hi", 1), textPrompt(copilot, poll, "i1", "hi", 0)},
			[]bool{false, true, true}},
		"copilot, an export without the text": {
			[]Event{textPrompt(copilot, hook, "", "hi", 0), textPrompt(copilot, poll, "i1", "hi", 0), textPrompt(copilot, otlp, "i1", "", 1)},
			[]bool{false, true, true}},
		"copilot, two ids of one text": {
			[]Event{textPrompt(copilot, otlp, "i1", "yes", 0), textPrompt(copilot, poll, "i2", "yes", 1)},
			[]bool{false, false}},
		"copilot, a prompt another id joined": {
			[]Event{textPrompt(copilot, hook, "", "yes", 0), textPrompt(copilot, poll, "i1", "yes", 0), textPrompt(copilot, otlp, "i2", "yes", 1)},
			[]bool{false, true, false}},
		"vscode, an export of the transformed prompt": {
			[]Event{textPrompt(vscode, hook, "", "explain", 0), textPrompt(vscode, otlp, "i1",
				"<current_datetime>2026-05-24T17:44:52.234-04:00</current_datetime>\n\nexplain\n\n<system_reminder>\nbe brief\n</system_reminder>", 1)},
			[]bool{false, true}},
		"a runtime without the rule": {
			[]Event{textPrompt(HarnessGrok, hook, "", "hi", 0), textPrompt(HarnessGrok, poll, "", "hi", 0)},
			[]bool{false, false}},
	} {
		if got := repeatsOf(tc.log); !sameRepeats(got, tc.want) {
			t.Errorf("%s: repeats = %v, want %v", name, got, tc.want)
		}
		if got := screenLog(t, tc.log); !sameRepeats(got, tc.want) {
			t.Errorf("%s: marked = %v, want %v", name, got, tc.want)
		}
		// Every reader joins the same reports: one phase per report that is no repeat.
		phases := 0
		for _, repeat := range tc.want {
			if !repeat {
				phases++
			}
		}
		if got := len(ProjectPhases(tc.log)); got != phases {
			t.Errorf("%s: %d phases, want %d", name, got, phases)
		}
	}
}

// VS Code's Agent Host reports a call on its hooks and in its session store under the Copilot
// runtime's id; the model's id on a chat span still names no call.
func TestVSCodeAgentHostCallsAreOneAction(t *testing.T) {
	log := []Event{
		repeatReport(HarnessVSCodeCopilot, CollectionMethodHook, "tool.invoked", "e1", "call_nY3kVq81TzWm5cRbL0aXeJ7d"),
		repeatReport(HarnessVSCodeCopilot, CollectionMethodPoll, "tool.invoked", "e2", "call_nY3kVq81TzWm5cRbL0aXeJ7d"),
		repeatReport(HarnessVSCodeCopilot, CollectionMethodOTLP, "tool.invoked", "e3", "call_nY3kVq81TzWm5cRbL0aXeJ7d"),
	}
	if got, want := repeatsOf(log), []bool{false, true, false}; !sameRepeats(got, want) {
		t.Errorf("repeats = %v, want %v", got, want)
	}
}
