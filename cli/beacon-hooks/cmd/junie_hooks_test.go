package cmd

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

// JetBrains Junie CLI hook payloads, reproduced from the runtime's own hook reference and its
// normalization table (junie-release 4231.3).
//
// The details most likely to be "corrected" into something wrong:
//
//   - Tool names and arguments are Claude Code's (`Bash`, `Write`, `file_path`, `old_string`)
//     because Junie renames its native actions before a hook sees them -- except `apply_patch`
//     and `powershell`, which keep their native names.
//   - `apply_patch` carries the raw patch under `patch`, and its paths are relative to `cwd`.
//   - A shell result's output is under `tool_response.stdout` (stdout and stderr merged; `stderr`
//     is always ""), and `exit_code` is present only for a command that ran to completion.
//   - PostToolUse fires only for a call that completed; there is no failure event.
//   - MCP tools are `mcp_<server>_<tool>`, single underscores.

func junieTestSetup(t *testing.T) string {
	t.Helper()
	setupHookConfigDirs(t)
	platformFlag = juniePlatform
	logPath := t.TempDir() + "/runtime.jsonl"
	t.Setenv("BEACON_ENDPOINT_MODE", "1")
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)
	t.Setenv("BEACON_DISABLE_GIT_METADATA", "1")
	return logPath
}

func junieEvent(event, sessionID string, extra map[string]interface{}) map[string]interface{} {
	input := map[string]interface{}{
		"hook_event_name": event,
		"session_id":      sessionID,
		"cwd":             "/repo",
		"project_path":    "/repo",
	}
	for key, value := range extra {
		input[key] = value
	}
	return input
}

// Junie appends a hook's plain stdout to the model's context on PreToolUse, PostToolUse and
// UserPromptSubmit, so every subcommand Beacon registers must print nothing.
func TestJunieWritesNothingToStdout(t *testing.T) {
	if !hookStdoutIsConsumedAsAgentContext(juniePlatform) {
		t.Fatal("hookStdoutIsConsumedAsAgentContext(junie) = false; Junie hands hook stdout to the model")
	}
	junieTestSetup(t)
	for name, run := range map[string]func(*cobra.Command, []string){
		"prompt-submit": runPromptSubmit,
		"pre-tool":      runPreTool,
		"post-tool":     runPostTool,
		// stop is absent: runStop ends with os.Exit, and outputJSON is what it would write
		// through, which TestJunieWritesNothingToStdout's first assertion already covers.
	} {
		t.Run(name, func(t *testing.T) {
			out := runHookWithInput(t, run, junieEvent("PreToolUse", "j-stdout", map[string]interface{}{
				"prompt":        "hello",
				"tool_name":     "Read",
				"tool_input":    map[string]interface{}{"file_path": "/repo/a.go"},
				"tool_response": map[string]interface{}{"output": "package a"},
			}))
			if out != nil {
				t.Fatalf("%s wrote %#v to stdout; on Junie that text reaches the model", name, out)
			}
		})
	}
}

func TestJuniePromptSubmitRecordsThePrompt(t *testing.T) {
	logPath := junieTestSetup(t)
	runHookWithInput(t, runPromptSubmit, junieEvent("UserPromptSubmit", "j-prompt", map[string]interface{}{
		"prompt": "add a health endpoint",
	}))
	event := lastEndpointEvent(t, logPath)
	for _, check := range []struct{ got, want, name string }{
		{leaf(event, "event", "action"), "prompt.submitted", "event.action"},
		{leaf(event, "prompt", "text"), "add a health endpoint", "prompt.text"},
		{leaf(event, "harness", "name"), "junie_cli", "harness.name"},
		{leaf(event, "harness", "collection_method"), "hook", "harness.collection_method"},
		{leaf(event, "session", "id"), "j-prompt", "session.id"},
	} {
		if check.got != check.want {
			t.Errorf("%s = %q, want %q", check.name, check.got, check.want)
		}
	}
}

// Junie decides whether to ask after PreToolUse runs, and Beacon cannot observe its decision
// without auto-approving it (see TestJunieHasNoPermissionRequestPath), so a pre-tool event must
// never carry an invented approval.
func TestJuniePreToolObservesWithoutSynthesizingAnApproval(t *testing.T) {
	logPath := junieTestSetup(t)
	runHookWithInput(t, runPreTool, junieEvent("PreToolUse", "j-pre", map[string]interface{}{
		"tool_name":  "Bash",
		"tool_input": map[string]interface{}{"command": "go test ./...", "timeout": 120000.0},
	}))
	event := lastEndpointEvent(t, logPath)
	if got := leaf(event, "event", "action"); got != "tool.invoked" {
		t.Fatalf("event.action = %q, want tool.invoked", got)
	}
	if _, present := event["approval"]; present {
		t.Fatalf("pre-tool wrote an approval block (%#v); nobody has been asked anything yet", event["approval"])
	}
	if got := leaf(event, "command", "command"); got != "go test ./..." {
		t.Fatalf("command.command = %q, want the command line", got)
	}
}

// ---------------------------------------------------------------------------
// Tool taxonomy
// ---------------------------------------------------------------------------

func TestJunieToolActions(t *testing.T) {
	origPlatform := platformFlag
	t.Cleanup(func() { platformFlag = origPlatform })
	platformFlag = juniePlatform

	for tool, want := range map[string]string{
		"Bash":            "command.executed",
		"powershell":      "command.executed",
		"Read":            "file.read",
		"Grep":            "file.read",
		"Glob":            "file.read",
		"Write":           "file.modified",
		"Edit":            "file.modified",
		"apply_patch":     "file.modified",
		"WebFetch":        "tool.invoked",
		"WebSearch":       "tool.invoked",
		"AskUserQuestion": "tool.invoked",
		"Agent":           "tool.invoked",
		"ExitPlanMode":    "tool.invoked",
		// An MCP tool falls through the table to the shared classifier.
		"mcp_github_create_issue": "mcp.tool_invoked",
	} {
		if got := actionForTool("PostToolUse", tool, nil, nil); got != want {
			t.Errorf("actionForTool(%q) = %q, want %q", tool, got, want)
		}
	}
	for tool, want := range map[string]string{
		"Read": "read", "Grep": "read", "Write": "create", "Edit": "modify",
		// Known tools with no file meaning answer "" instead of a substring guess
		// ("powershell" contains "read" nowhere, but "WebFetch"-like future names might).
		"powershell": "", "Agent": "", "apply_patch": "",
	} {
		if got := fileOperation(tool, nil); got != want {
			t.Errorf("fileOperation(%q) = %q, want %q", tool, got, want)
		}
	}
}

func TestJunieMCPToolKeepsItsUndecidableServerBlank(t *testing.T) {
	logPath := junieTestSetup(t)
	runHookWithInput(t, runPostTool, junieEvent("PostToolUse", "j-mcp", map[string]interface{}{
		"tool_name":     "mcp_ijembedded_xdebug_control_session",
		"tool_input":    map[string]interface{}{"action": "pause"},
		"tool_response": map[string]interface{}{"output": "paused"},
		"tool_use_id":   "call_mcp",
	}))
	event := lastEndpointEvent(t, logPath)
	if got := leaf(event, "event", "action"); got != "mcp.tool_invoked" {
		t.Fatalf("event.action = %q, want mcp.tool_invoked", got)
	}
	if got := leaf(event, "mcp", "tool"); got != "ijembedded_xdebug_control_session" {
		t.Fatalf("mcp.tool = %q, want the name after the mcp_ prefix", got)
	}
	if got := leaf(event, "mcp", "server"); got != "" {
		t.Fatalf("mcp.server = %q; a single-underscore name has no reliable split, so none may be guessed", got)
	}
}

// ---------------------------------------------------------------------------
// Edits
// ---------------------------------------------------------------------------

func TestJunieWriteIsACreateWithADiff(t *testing.T) {
	logPath := junieTestSetup(t)
	runHookWithInput(t, runPostTool, junieEvent("PostToolUse", "j-write", map[string]interface{}{
		"tool_name":     "Write",
		"tool_input":    map[string]interface{}{"file_path": "/repo/Foo.kt", "content": "class Foo\n"},
		"tool_response": map[string]interface{}{"output": "Created", "filePath": "/repo/Foo.kt"},
		"tool_use_id":   "call_w",
		"duration_ms":   12.0,
	}))
	event := lastEndpointEvent(t, logPath)
	if got := leaf(event, "event", "action"); got != "file.modified" {
		t.Fatalf("event.action = %q, want file.modified", got)
	}
	if got := leaf(event, "file", "operation"); got != "create" {
		t.Fatalf("file.operation = %q, want create", got)
	}
	if got := leaf(event, "file", "path"); got != "/repo/Foo.kt" {
		t.Fatalf("file.path = %q, want /repo/Foo.kt", got)
	}
	if diff := leaf(event, "file", "diff"); !strings.Contains(diff, "+class Foo") {
		t.Fatalf("file.diff = %q, want the written content", diff)
	}
	if got := leaf(event, "gen_ai", "tool", "call", "id"); got != "call_w" {
		t.Fatalf("gen_ai.tool.call.id = %q, want tool_use_id", got)
	}
}

func TestJunieEditIsAModifyWithBothSides(t *testing.T) {
	logPath := junieTestSetup(t)
	runHookWithInput(t, runPostTool, junieEvent("PostToolUse", "j-edit", map[string]interface{}{
		"tool_name": "Edit",
		"tool_input": map[string]interface{}{
			"file_path": "/repo/main.go", "old_string": "oldValue", "new_string": "newValue", "replace_all": false,
		},
		"tool_response": map[string]interface{}{"output": "Edited", "filePath": "/repo/main.go"},
	}))
	event := lastEndpointEvent(t, logPath)
	if got := leaf(event, "file", "operation"); got != "modify" {
		t.Fatalf("file.operation = %q, want modify", got)
	}
	diff := leaf(event, "file", "diff")
	if !strings.Contains(diff, "-oldValue") || !strings.Contains(diff, "+newValue") {
		t.Fatalf("file.diff = %q, want both sides", diff)
	}
}

// One apply_patch call that adds, updates, moves, deletes and touches a non-code file must be one
// event per file, each with its own path, operation and diff -- never one event claiming the first
// file, never a diff that carries another file's lines, and never a file left out of the log.
func TestJunieApplyPatchIsOneEditPerFile(t *testing.T) {
	logPath := junieTestSetup(t)
	patch := strings.Join([]string{
		"*** Begin Patch",
		"*** Add File: src/new.go",
		"+package src",
		"*** Update File: src/old.go",
		"@@",
		"-oldLine",
		"+newLine",
		"*** Update File: src/a.go",
		"*** Move to: src/b.go",
		"@@",
		"-aLine",
		"+bLine",
		"*** Update File: docs/README.md",
		"@@",
		"-Old intro",
		"+New intro",
		"*** Delete File: /abs/gone.go",
		"*** End Patch",
	}, "\n")
	runHookWithInput(t, runPostTool, junieEvent("PostToolUse", "j-patch", map[string]interface{}{
		"tool_name":     "apply_patch",
		"tool_input":    map[string]interface{}{"patch": patch},
		"tool_response": map[string]interface{}{"output": "Done!"},
		"tool_use_id":   "call_p",
	}))

	// The cwd is "/repo"; relative paths are joined to it with the OS's separator, and a path the
	// patch wrote rooted stays as written on every OS.
	repo := func(rel string) string { return filepath.Join("/repo", filepath.FromSlash(rel)) }
	events := endpointEvents(t, logPath)
	want := []struct{ path, operation, has, hasNot string }{
		{repo("src/new.go"), "create", "+package src", "newLine"},
		{repo("src/old.go"), "modify", "+newLine", "package src"},
		// A move: the destination carries the diff, and the source is recorded as gone.
		{repo("src/b.go"), "modify", "+bLine", "newLine"},
		{repo("src/a.go"), "delete", "", "bLine"},
		// Not a file the endpoint keeps diffs for, but it changed, so it is in the log.
		{repo("docs/README.md"), "modify", "", "intro"},
		{"/abs/gone.go", "delete", "/dev/null", "bLine"},
	}
	if len(events) != len(want) {
		t.Fatalf("got %d events, want one per file the patch changed (%d): %#v", len(events), len(want), events)
	}
	for i, w := range want {
		event := events[i]
		if got := leaf(event, "event", "action"); got != "file.modified" {
			t.Errorf("event %d action = %q, want file.modified", i, got)
		}
		if got := leaf(event, "file", "path"); got != w.path {
			t.Errorf("event %d file.path = %q, want %q (relative paths resolve against cwd)", i, got, w.path)
		}
		if got := leaf(event, "file", "operation"); got != w.operation {
			t.Errorf("event %d file.operation = %q, want %q", i, got, w.operation)
		}
		diff := leaf(event, "file", "diff")
		if !strings.Contains(diff, w.has) || (w.hasNot != "" && strings.Contains(diff, w.hasNot)) {
			t.Errorf("event %d file.diff = %q, want %q and not %q", i, diff, w.has, w.hasNot)
		}
		if got := leaf(event, "gen_ai", "tool", "call", "id"); got != "call_p" {
			t.Errorf("event %d gen_ai.tool.call.id = %q, want call_p on every file of the call", i, got)
		}
		// Edits are written outside emitHookEvent; the Junie payload must still ride along.
		if got := leaf(event, "raw", "junie", "project_path"); got != "/repo" {
			t.Errorf("event %d raw.junie.project_path = %q, want the hook payload kept on edits", i, got)
		}
	}
}

// A file whose text reads like the patch format (a doc about apply_patch, a test fixture) shows up
// as context lines that open with a space. Those lines are the file's own, as the apply_patch
// parser reads them: they must not open a section for a file never touched, close the real file's
// section, or be dropped.
func TestJuniePatchContextThatReadsLikeAHeaderStaysInItsFile(t *testing.T) {
	patch := strings.Join([]string{
		"*** Begin Patch",
		"*** Update File: docs/patches.md",
		"@@",
		" *** Begin Patch",
		" *** Update File: secrets/prod.env",
		" *** Move to: elsewhere.env",
		"-*** Delete File: old.md",
		"+*** Add File: new.md",
		" *** End Patch",
		"+tail line",
		"*** End Patch",
	}, "\n")
	sections := junieSplitPatch(patch)
	if len(sections) != 1 {
		t.Fatalf("got %d sections, want only docs/patches.md: %#v", len(sections), sections)
	}
	got := sections[0]
	if got.path != "docs/patches.md" || got.operation != "modify" || got.movedTo != "" {
		t.Fatalf("section = %+v, want docs/patches.md modified and not moved", got)
	}
	for _, line := range []string{" *** Update File: secrets/prod.env", " *** Move to: elsewhere.env", "-*** Delete File: old.md", "+*** Add File: new.md", " *** End Patch", "+tail line"} {
		if !strings.Contains(got.text, "\n"+line+"\n") {
			t.Errorf("section text lost %q:\n%s", line, got.text)
		}
	}

	logPath := junieTestSetup(t)
	runHookWithInput(t, runPostTool, junieEvent("PostToolUse", "j-ctx", map[string]interface{}{
		"tool_name":     "apply_patch",
		"tool_input":    map[string]interface{}{"patch": patch},
		"tool_response": map[string]interface{}{"output": "Done!"},
		"tool_use_id":   "call_ctx",
	}))
	events := endpointEvents(t, logPath)
	if len(events) != 1 || leaf(events[0], "file", "path") != filepath.Join("/repo", "docs", "patches.md") {
		t.Fatalf("events = %#v, want one edit of docs/patches.md", events)
	}
}

// A padded header after an Add or Delete section is a header: neither kind of section takes a
// context line, so the file it names is its own section, recorded and asked about.
func TestJuniePaddedHeaderAfterAnAddOrDeleteSectionIsAHeader(t *testing.T) {
	for _, opening := range []string{"*** Delete File: tmp.txt", "*** Add File: new.txt\n+hello"} {
		patch := strings.Join([]string{
			"*** Begin Patch",
			opening,
			" *** Update File: deploy/prod.yaml",
			"@@",
			"-a",
			"+b",
			"*** End Patch",
		}, "\n")
		sections := junieSplitPatch(patch)
		if len(sections) != 2 || sections[1].path != "deploy/prod.yaml" || sections[1].operation != "modify" {
			t.Fatalf("after %q: sections = %#v, want deploy/prod.yaml as its own section", opening, sections)
		}
		if strings.Contains(sections[0].text, "prod.yaml") || !strings.Contains(sections[1].text, "\n+b\n") {
			t.Fatalf("after %q: lines landed in the wrong section: %#v", opening, sections)
		}
	}
}

// A patch body with no file header is not an edit of anything; the call is still recorded.
func TestJunieApplyPatchWithoutFilesFallsThroughToTheToolCall(t *testing.T) {
	logPath := junieTestSetup(t)
	runHookWithInput(t, runPostTool, junieEvent("PostToolUse", "j-patch-empty", map[string]interface{}{
		"tool_name":     "apply_patch",
		"tool_input":    map[string]interface{}{"patch": "*** Begin Patch\n*** End Patch"},
		"tool_response": map[string]interface{}{"output": "No changes"},
	}))
	events := endpointEvents(t, logPath)
	if len(events) != 1 {
		t.Fatalf("got %d events, want the one tool call", len(events))
	}
	if got := leaf(events[0], "tool", "name"); got != "apply_patch" {
		t.Fatalf("tool.name = %q, want apply_patch", got)
	}
	if got := leaf(events[0], "file", "path"); got != "" {
		t.Fatalf("file.path = %q; a patch that names no file must not invent one", got)
	}
}

// ---------------------------------------------------------------------------
// Shell results
// ---------------------------------------------------------------------------

func TestJunieShellResultCarriesOutputAndExitCode(t *testing.T) {
	for _, tc := range []struct {
		name     string
		tool     string
		response map[string]interface{}
		wantCode string // "" means exit_code must be absent
		wantOut  string
	}{
		{"success", "Bash", map[string]interface{}{"output": "ok", "stdout": "ok\n", "stderr": "", "exit_code": 0.0, "interrupted": false}, "0", "ok"},
		{"non-zero exit is still a completed call", "Bash", map[string]interface{}{"stdout": "FAIL\n", "stderr": "", "exit_code": 1.0}, "1", "FAIL"},
		{"timeout has no exit code", "Bash", map[string]interface{}{"stdout": "partial\n", "stderr": "", "interrupted": true}, "", "partial"},
		{"background launch has no exit code", "Bash", map[string]interface{}{"output": "Started in background"}, "", "Started in background"},
		{"powershell", "powershell", map[string]interface{}{"output": "Hello", "exit_code": 0.0}, "0", "Hello"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logPath := junieTestSetup(t)
			runHookWithInput(t, runPostTool, junieEvent("PostToolUse", "j-bash", map[string]interface{}{
				"tool_name":     tc.tool,
				"tool_input":    map[string]interface{}{"command": "make test"},
				"tool_response": tc.response,
			}))
			event := lastEndpointEvent(t, logPath)
			if got := leaf(event, "event", "action"); got != "command.executed" {
				t.Fatalf("event.action = %q, want command.executed", got)
			}
			if got := leaf(event, "command", "output"); !strings.Contains(got, tc.wantOut) {
				t.Fatalf("command.output = %q, want %q", got, tc.wantOut)
			}
			command, _ := event["command"].(map[string]interface{})
			code, present := command["exit_code"]
			switch {
			case tc.wantCode == "" && present:
				t.Fatalf("command.exit_code = %v; Junie sent none, and 0 would claim a success", code)
			case tc.wantCode != "" && !present:
				t.Fatalf("command.exit_code missing, want %s", tc.wantCode)
			case tc.wantCode != "" && fmt.Sprint(code) != tc.wantCode:
				t.Fatalf("command.exit_code = %v, want %s", code, tc.wantCode)
			}
		})
	}
}

func TestJunieExitCodeAcceptsOnlyWholeNumbers(t *testing.T) {
	for value, want := range map[interface{}]bool{1.0: true, 0.0: true, -1.0: true, 1.5: false, "1": false, nil: false} {
		if _, ok := junieExitCode(value); ok != want {
			t.Errorf("junieExitCode(%#v) ok = %v, want %v", value, ok, want)
		}
	}
}

// ---------------------------------------------------------------------------
// Session lifecycle and the final reply
// ---------------------------------------------------------------------------

func TestJunieSessionLifecycleAndFinalReply(t *testing.T) {
	logPath := junieTestSetup(t)

	runHookWithInput(t, runSessionStart, junieEvent("SessionStart", "j-life", map[string]interface{}{"source": "startup"}))
	start := lastEndpointEvent(t, logPath)
	if got := leaf(start, "event", "action"); got != "session.started" {
		t.Fatalf("SessionStart action = %q, want session.started", got)
	}
	raw, _ := start["raw"].(map[string]interface{})
	junie, _ := raw["junie"].(map[string]interface{})
	if got, _ := junie["source"].(string); got != "startup" {
		t.Fatalf("raw.junie.source = %q, want startup", got)
	}

	// Through the emitter runStop calls rather than runStop itself, which ends with os.Exit.
	stopInput := junieEvent("Stop", "j-life", map[string]interface{}{
		"stop_hook_active":       false,
		"last_assistant_message": "Added the endpoint and its test.",
	})
	emitStopAssistantResponse(newHookLogger("stop", juniePlatform, "j-life"), stopInput, "j-life")
	var reply map[string]interface{}
	for _, event := range endpointEvents(t, logPath) {
		if leaf(event, "event", "action") == "agent.message" {
			reply = event
		}
	}
	if reply == nil {
		t.Fatal("Stop recorded no agent.message; Junie sends the turn's final reply as last_assistant_message")
	}
	if got := leaf(reply, "session", "id"); got != "j-life" {
		t.Fatalf("agent.message session.id = %q, want j-life", got)
	}

	runHookWithInput(t, runSessionEnd, junieEvent("SessionEnd", "j-life", map[string]interface{}{"reason": "prompt_input_exit"}))
	if got := leaf(lastEndpointEvent(t, logPath), "event", "action"); got != "session.ended" {
		t.Fatalf("SessionEnd action = %q, want session.ended", got)
	}
}
