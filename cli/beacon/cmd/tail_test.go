package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

func TestFollowTailPrintsAppendsAndFollowsRotation(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "runtime.jsonl")
	writeTailEvents(t, logPath, tailTestEvent("old", "claude_code", "command.executed"))

	command := tailTestEvent("new-command", "claude_code", "command.executed")
	exit := 0
	command.Command = &schema.CommandInfo{Command: "go test ./...", ExitCode: &exit, DurationMS: 3100}
	rotated := tailTestEvent("rotated", "codex_cli", "file.modified")
	rotated.File = &schema.FileInfo{Path: "cmd/tail.go", Operation: "edit", Diff: "@@ -1 +1,2 @@\n-old\n+new\n+more\n"}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	step := 0
	wait := func(context.Context, time.Duration) error {
		step++
		switch step {
		case 1:
			appendTailEvents(t, logPath, command)
		case 2:
			if err := os.Rename(logPath, logPath+".1"); err != nil {
				t.Fatal(err)
			}
			writeTailEvents(t, logPath, rotated)
		case 4:
			cancel()
			return context.Canceled
		}
		return nil
	}
	var out bytes.Buffer
	err := followTail(ctx, &out, tailOptions{path: logPath, wait: wait, pollInterval: time.Nanosecond})
	if err != nil {
		t.Fatal(err)
	}
	got := out.String()
	if strings.Contains(got, "old") {
		t.Fatalf("default tail replayed an existing event:\n%s", got)
	}
	for _, want := range []string{"claude_code", "$ go test ./... exit 0 3.1s", "codex_cli", "edit cmd/tail.go +2 −1"} {
		if !strings.Contains(got, want) {
			t.Fatalf("tail output missing %q:\n%s", want, got)
		}
	}
}

func TestFollowTailKeepsAnInitialPartialLine(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	event := tailTestEvent("partial", "claude_code", "tool.completed")
	event.Tool = &schema.ToolInfo{Name: "Read"}
	line, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	cut := len(line) / 2
	if err := os.WriteFile(logPath, line[:cut], 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	step := 0
	wait := func(context.Context, time.Duration) error {
		step++
		if step == 1 {
			file, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0600)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := file.Write(append(line[cut:], '\n')); err != nil {
				t.Fatal(err)
			}
			_ = file.Close()
			return nil
		}
		cancel()
		return context.Canceled
	}
	var out bytes.Buffer
	if err := followTail(ctx, &out, tailOptions{path: logPath, wait: wait}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "tool Read") {
		t.Fatalf("completed initial line was lost:\n%s", out.String())
	}
}

func TestFollowTailReadsFirstEventsWhenLogAppearsAfterStart(t *testing.T) {
	for _, test := range []struct {
		name  string
		since time.Time
	}{
		{name: "without since"},
		{name: "with since", since: time.Unix(0, 0)},
	} {
		t.Run(test.name, func(t *testing.T) {
			logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
			first := tailTestEvent("first", "claude_code", "tool.completed")
			first.Tool = &schema.ToolInfo{Name: "first-after-create"}

			ctx, cancel := context.WithCancel(context.Background())
			step := 0
			wait := func(context.Context, time.Duration) error {
				step++
				if step == 1 {
					writeTailEvents(t, logPath, first)
					return nil
				}
				cancel()
				return context.Canceled
			}
			var out bytes.Buffer
			if err := followTail(ctx, &out, tailOptions{
				path: logPath, since: test.since, wait: wait, pollInterval: time.Nanosecond,
			}); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(out.String(), "tool first-after-create") {
				t.Fatalf("first event from newly created log was lost:\n%s", out.String())
			}
		})
	}
}

func TestFollowTailSinceFiltersFailuresAndHarness(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "runtime.jsonl")
	old := tailTestEvent("old", "claude_code", "tool.failed")
	old.Timestamp = "2026-01-01T09:00:00Z"
	wrongHarness := tailTestEvent("cursor", "cursor", "tool.failed")
	failed := tailTestEvent("failed", "claude_code", "tool.failed")
	failed.Tool = &schema.ToolInfo{Name: "github.create_pull_request"}
	exit := 2
	commandFailed := tailTestEvent("command-failed", "claude_code", "command.executed")
	commandFailed.Command = &schema.CommandInfo{Command: "go test ./...", ExitCode: &exit}
	errorFailed := tailTestEvent("error-failed", "claude_code", "mcp.tool_invoked")
	errorFailed.MCP = &schema.MCPInfo{Server: "github", Tool: "create_issue"}
	errorFailed.Error = &schema.ErrorInfo{Type: "tool_error"}
	success := tailTestEvent("success", "claude_code", "tool.completed")
	writeTailEvents(t, logPath, old, wrongHarness, failed, commandFailed, errorFailed, success)

	ctx, cancel := context.WithCancel(context.Background())
	wait := func(context.Context, time.Duration) error {
		cancel()
		return context.Canceled
	}
	var out bytes.Buffer
	err := followTail(ctx, &out, tailOptions{
		path: logPath, since: time.Date(2026, 1, 1, 9, 30, 0, 0, time.UTC), harness: "claude_code", failures: true,
		wait: wait, pollInterval: time.Nanosecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	got := out.String()
	if !strings.Contains(got, "github.create_pull_request failed") ||
		!strings.Contains(got, "$ go test ./... exit 2 failed") ||
		!strings.Contains(got, "github.create_issue failed") ||
		strings.Contains(got, "cursor") || strings.Contains(got, "tool.completed") {
		t.Fatalf("filtered output =\n%s", got)
	}
}

func TestFollowTailSinceReplaysPinnedFileOnceAcrossRotation(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "runtime.jsonl")
	old := tailTestEvent("old-pinned", "claude_code", "tool.completed")
	old.Tool = &schema.ToolInfo{Name: "old-pinned"}
	replacement := tailTestEvent("new-replacement", "codex_cli", "tool.completed")
	replacement.Tool = &schema.ToolInfo{Name: "new-replacement"}
	writeTailEvents(t, logPath, old)

	ctx, cancel := context.WithCancel(context.Background())
	step := 0
	var out bytes.Buffer
	err := followTail(ctx, &out, tailOptions{
		path:  logPath,
		since: time.Unix(0, 0),
		beforeReplay: func() {
			if err := os.Rename(logPath, logPath+".1"); err != nil {
				t.Fatal(err)
			}
			writeTailEvents(t, logPath, replacement)
		},
		wait: func(context.Context, time.Duration) error {
			step++
			if step == 2 {
				cancel()
				return context.Canceled
			}
			return nil
		},
		pollInterval: time.Nanosecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"old-pinned", "new-replacement"} {
		if got := strings.Count(out.String(), id); got != 1 {
			t.Fatalf("event %q appeared %d times, want once:\n%s", id, got, out.String())
		}
	}
}

func TestFollowTailJSONRoundTripsRawEvent(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	event := tailTestEvent("json", "claude_code", "approval.requested")
	writeTailEvents(t, logPath, event)
	ctx, cancel := context.WithCancel(context.Background())
	var out bytes.Buffer
	err := followTail(ctx, &out, tailOptions{
		path: logPath, since: time.Unix(0, 0), jsonOutput: true,
		wait: func(context.Context, time.Duration) error { cancel(); return context.Canceled },
	})
	if err != nil {
		t.Fatal(err)
	}
	var roundTrip schema.Event
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &roundTrip); err != nil {
		t.Fatalf("JSON output is not an event: %v\n%s", err, out.String())
	}
	if roundTrip.Event.ID != event.Event.ID || roundTrip.Event.Action != event.Event.Action {
		t.Fatalf("round trip = %+v, want id/action from %+v", roundTrip.Event, event.Event)
	}
}

func TestRenderTailLineStripsControlsAndTruncates(t *testing.T) {
	event := tailTestEvent("command", "claude_code", "command.executed")
	event.Command = &schema.CommandInfo{Command: "printf safe\x1b[31m\nsecond line"}
	got := renderTailLine(event, tailOptions{width: 50})
	if strings.ContainsAny(got, "\x1b\n\r") || !strings.Contains(got, "printf safe") {
		t.Fatalf("unsafe rendered line %q", got)
	}
	if len([]rune(got)) > 50 || !strings.HasSuffix(got, "…") {
		t.Fatalf("rendered line was not truncated to 50 columns: %q (%d)", got, len([]rune(got)))
	}
}

func TestTailSummaryCommandUsesFirstLine(t *testing.T) {
	event := tailTestEvent("multiline-command", "claude_code", "command.executed")
	event.Command = &schema.CommandInfo{Command: "printf safe\x1b[31m\nsecond line must stay hidden"}

	got := tailSummary(event, false)
	if !strings.Contains(got, "printf safe") || strings.Contains(got, "\x1b") {
		t.Fatalf("first command line was not sanitized and preserved: %q", got)
	}
	if strings.Contains(got, "second line") {
		t.Fatalf("command summary exposed a later command line: %q", got)
	}
}

func TestRenderTailLineColorsHarnessInPlace(t *testing.T) {
	event := tailTestEvent("color", "same", "tool.completed")
	event.Timestamp = "same"
	event.Tool = &schema.ToolInfo{Name: "Read"}
	color := tailHarnessColor(event.Harness.Name)
	got := renderTailLine(event, tailOptions{color: true})
	wantPrefix := "same " + color + "same" + resetColor
	if !strings.HasPrefix(got, wantPrefix) {
		t.Fatalf("harness field was not colored in place:\n got %q\nwant prefix %q", got, wantPrefix)
	}

	got = renderTailLine(event, tailOptions{color: true, width: 8})
	if !strings.HasPrefix(got, "same "+color+"sa") || !strings.HasSuffix(got, "…"+resetColor) {
		t.Fatalf("truncated harness lost its color: %q", got)
	}
}

func TestTailContentIsOptIn(t *testing.T) {
	event := tailTestEvent("prompt", "claude_code", "prompt.submitted")
	event.Prompt = &schema.PromptInfo{Text: "secret prompt text"}
	if got := tailSummary(event, false); strings.Contains(got, "secret") {
		t.Fatalf("prompt leaked without --content: %q", got)
	}
	if got := tailSummary(event, true); !strings.Contains(got, "secret prompt text") {
		t.Fatalf("prompt missing with --content: %q", got)
	}
}

// Harnesses write replies as agent.message (most), assistant.message, agent.response or
// agent.response.completed. --content shows the retained reply text for all of them and never the
// event's message, which is a label.
func TestTailContentShowsEveryHarnessReply(t *testing.T) {
	for _, action := range []string{"agent.message", "assistant.message", "agent.response", "agent.response.completed"} {
		event := tailTestEvent(action, "claude_code", action)
		event.Event.Category = "agent"
		event.Message = "Claude Code assistant message"
		event.GenAI = &schema.GenAIInfo{Output: &schema.GenAIOutputInfo{Messages: asymptoteobserve.TextOutputMessages("the answer is 42")}}
		if got := tailSummary(event, true); got != "response  the answer is 42" {
			t.Fatalf("%s with --content = %q, want the reply text", action, got)
		}
		if got := tailSummary(event, false); got != action {
			t.Fatalf("%s without --content = %q, want the action only", action, got)
		}
	}
	// OpenCode's end of turn carries no reply text, only a label, which is never shown as one.
	done := tailTestEvent("done", "opencode", "agent.response.completed")
	done.Event.Category = "session"
	done.Message = "OpenCode assistant response completed"
	if got := tailSummary(done, true); got != "agent.response.completed" {
		t.Fatalf("turn end with --content = %q, want the action, not the label", got)
	}
}

// --harness takes the install name (claude, codex) as well as the recorded one, as the other
// harness filters do.
func TestTailHarnessFilterNormalizesNames(t *testing.T) {
	event := tailTestEvent("h", "claude_code", "tool.completed")
	for _, flag := range []string{"claude", "claude_code", "Claude-Code"} {
		if !tailMatches(event, tailOptions{harness: asymptoteobserve.NormalizeHarnessName(flag)}) {
			t.Fatalf("--harness %s did not match a claude_code event", flag)
		}
	}
	if tailMatches(event, tailOptions{harness: asymptoteobserve.NormalizeHarnessName("codex")}) {
		t.Fatal("--harness codex matched a claude_code event")
	}
}

// --project/--cwd accepts . and relative or trailing-slash paths, resolved like beacon share --cwd,
// and still a bare project name.
func TestTailProjectFilterResolvesPaths(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	event := tailTestEvent("p", "codex_cli", "file.modified")
	event.Session.WorkingDirectory = wd
	for _, flag := range []string{".", wd + string(os.PathSeparator), "../" + filepath.Base(wd), filepath.Base(wd)} {
		want, err := tailProjectFilter(flag)
		if err != nil {
			t.Fatal(err)
		}
		if !tailProjectMatches(event, want) {
			t.Fatalf("--project %q (resolved %q) did not match cwd %q", flag, want, wd)
		}
	}
	other, _ := tailProjectFilter(filepath.Join(wd, "elsewhere"))
	if tailProjectMatches(event, other) {
		t.Fatal("a different directory matched")
	}
}

// Ctrl-C cancels ctx; a replay or first read stops at the next line instead of running to the end.
func TestTailScanStopsWhenCanceled(t *testing.T) {
	var lines bytes.Buffer
	file, err := os.CreateTemp(t.TempDir(), "runtime-*.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	encodeTailEvents(t, file, tailTestEvent("a", "claude_code", "tool.completed"), tailTestEvent("b", "claude_code", "tool.completed"))
	_ = file.Close()
	data, _ := os.ReadFile(file.Name())
	lines.Write(data)
	ctx, cancel := context.WithCancel(context.Background())
	seen := 0
	err = scanTailLines(ctx, &lines, func(tailRecord) error { seen++; cancel(); return nil })
	if seen != 1 || err == nil {
		t.Fatalf("read %d events after cancel, err %v; want 1 and the context error", seen, err)
	}
}

func TestRenderTailLineKeepsApprovalHighlightAfterHarness(t *testing.T) {
	event := tailTestEvent("approval", "claude_code", "approval.requested")
	event.Command = &schema.CommandInfo{Command: "rm -rf build"}
	got := renderTailLine(event, tailOptions{color: true})
	_, after, ok := strings.Cut(got, "claude_code"+resetColor)
	if !ok || !strings.HasPrefix(after, boldColor+beaconOrange) {
		t.Fatalf("highlight not restored after the harness field: %q", got)
	}
}

// Lines the writer appends to the old file between tail's last read and the rename are read from
// the held file before tail moves to the new one.
func TestFollowTailReadsTheOldFileOnceMoreOnRotation(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	writeTailEvents(t, logPath, tailTestEvent("old", "claude_code", "tool.completed"))
	late := tailTestEvent("late", "claude_code", "command.executed")
	late.Command = &schema.CommandInfo{Command: "echo late-line"}
	fresh := tailTestEvent("fresh", "claude_code", "command.executed")
	fresh.Command = &schema.CommandInfo{Command: "echo fresh-line"}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rotated := false
	afterRead := func() {
		if rotated {
			return
		}
		rotated = true
		// Appended and rotated after tail's read and before its rotation check.
		appendTailEvents(t, logPath, late)
		if err := os.Rename(logPath, logPath+".1"); err != nil {
			t.Fatal(err)
		}
		writeTailEvents(t, logPath, fresh)
	}
	step := 0
	wait := func(context.Context, time.Duration) error {
		step++
		if step == 3 {
			cancel()
			return context.Canceled
		}
		return nil
	}
	var out bytes.Buffer
	if err := followTail(ctx, &out, tailOptions{path: logPath, wait: wait, afterRead: afterRead, pollInterval: time.Nanosecond}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"late-line", "fresh-line"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("output missing %q:\n%s", want, out.String())
		}
	}
}

// Restricting or sharing a system log swaps in a same-content copy; tail carries on from where it
// was rather than printing the log again.
func TestFollowTailContinuesThroughASameContentCopy(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "runtime.jsonl")
	first := tailTestEvent("first", "claude_code", "command.executed")
	first.Command = &schema.CommandInfo{Command: "echo first-line"}
	writeTailEvents(t, logPath, first)
	after := tailTestEvent("after", "claude_code", "command.executed")
	after.Command = &schema.CommandInfo{Command: "echo after-line"}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	step := 0
	wait := func(context.Context, time.Duration) error {
		step++
		switch step {
		case 1:
			data, err := os.ReadFile(logPath)
			if err != nil {
				t.Fatal(err)
			}
			copyPath := filepath.Join(dir, "copy.jsonl")
			if err := os.WriteFile(copyPath, data, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(logPath, filepath.Join(dir, "held.jsonl")); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(copyPath, logPath); err != nil {
				t.Fatal(err)
			}
		case 2:
			appendTailEvents(t, logPath, after)
		case 4:
			cancel()
			return context.Canceled
		}
		return nil
	}
	var out bytes.Buffer
	if err := followTail(ctx, &out, tailOptions{path: logPath, since: time.Unix(0, 0), wait: wait, pollInterval: time.Nanosecond}); err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(out.String(), "first-line"); got != 1 {
		t.Fatalf("first event printed %d times, want once:\n%s", got, out.String())
	}
	if !strings.Contains(out.String(), "after-line") {
		t.Fatalf("event appended to the copy missing:\n%s", out.String())
	}
}

func TestTailSummaryClassifiesToolFailureBeforePayload(t *testing.T) {
	tests := []struct {
		name  string
		apply func(*schema.Event)
	}{
		{name: "file info", apply: func(event *schema.Event) {
			event.File = &schema.FileInfo{Path: "cmd/tail.go", Operation: "edit"}
		}},
		{name: "command info", apply: func(event *schema.Event) {
			event.Command = &schema.CommandInfo{Command: "go test ./cmd"}
		}},
		{name: "MCP metadata", apply: func(event *schema.Event) {
			event.MCP = &schema.MCPInfo{Server: "github", Tool: "create_pull_request"}
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			event := tailTestEvent(test.name, "claude_code", "tool.failed")
			test.apply(&event)
			got := tailSummary(event, false)
			if !strings.HasPrefix(got, "tool") || !strings.HasSuffix(got, "failed") {
				t.Fatalf("summary = %q, want a failed tool summary", got)
			}
		})
	}
}

func TestTailProjectHandlesWindowsPaths(t *testing.T) {
	event := tailTestEvent("windows", "codex_cli", "file.modified")
	event.Session.WorkingDirectory = `C:\Users\person\work\agent-beacon`
	if got := tailProject(event); got != "agent-beacon" {
		t.Fatalf("project = %q", got)
	}
	if !tailProjectMatches(event, "agent-beacon") || !tailProjectMatches(event, event.Session.WorkingDirectory) {
		t.Fatal("project filter did not match the project name and cwd")
	}
}

func TestTailPermissionErrorUsesRestrictedLogHint(t *testing.T) {
	err := tailReadError("/var/log/beacon-agent/runtime.jsonl", fs.ErrPermission)
	for _, want := range []string{"permission denied", "beacon-log", addToGroupHint("<account>")} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("permission error missing %q: %v", want, err)
		}
	}
}

func tailTestEvent(id, harness, action string) schema.Event {
	return schema.Event{
		Timestamp: "2026-01-01T10:00:00Z",
		Event:     schema.EventInfo{ID: id, Action: action, Category: strings.SplitN(action, ".", 2)[0]},
		Harness:   schema.HarnessInfo{Name: harness},
		Session:   &schema.SessionInfo{ID: "session-1", WorkingDirectory: "/work/agent-beacon"},
	}
}

func writeTailEvents(t *testing.T, logPath string, events ...schema.Event) {
	t.Helper()
	file, err := os.Create(logPath)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	encodeTailEvents(t, file, events...)
}

func appendTailEvents(t *testing.T, logPath string, events ...schema.Event) {
	t.Helper()
	file, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	encodeTailEvents(t, file, events...)
}

func encodeTailEvents(t *testing.T, file *os.File, events ...schema.Event) {
	t.Helper()
	encoder := json.NewEncoder(file)
	for _, event := range events {
		if err := encoder.Encode(event); err != nil {
			t.Fatal(err)
		}
	}
}
