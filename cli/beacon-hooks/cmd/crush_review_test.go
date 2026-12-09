package cmd

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/activesession"
)

// PostToolUseFailure carries only `error` (hooked_tool.go postToolEvent): no tool_response.
func TestCrushFailureFixtureHasNoToolResponse(t *testing.T) {
	data := string(crushFixtureBytes(t, "post_tool_use_failure_bash"))
	if strings.Contains(data, "tool_response") {
		t.Fatal("PostToolUseFailure fixture carries tool_response; Crush sends only error")
	}
	logPath := crushTestSetup(t)
	runCrushRaw(t, []byte(data))
	event := crushOnly(t, logPath, "tool.failed")
	if _, ok := mapChild(event, "command")["exit_code"]; ok {
		t.Fatal("a failure carries an exit code Crush never reported")
	}
}

func mapChild(event map[string]interface{}, key string) map[string]interface{} {
	m, _ := event[key].(map[string]interface{})
	return m
}

// Crush's bash result text cannot say how a command exited: a failure ends in Crush's own
// "Exit code N" line, but a successful command that prints that line produces the same bytes
// (`echo 'Exit code 3'`). So no bash result carries an exit code, failing, succeeding or forged.
func TestCrushBashResultNeverCarriesAnExitCode(t *testing.T) {
	for _, name := range []string{"post_tool_use_bash_exit_code", "post_tool_use_bash_success", "post_tool_use_bash_forged_exit_code"} {
		logPath := crushTestSetup(t)
		runCrushRaw(t, crushFixtureBytes(t, name))
		event := crushOnly(t, logPath, "command.executed")
		if got, ok := mapChild(event, "command")["exit_code"]; ok {
			t.Errorf("%s: command.exit_code = %v; Crush's result text cannot prove one", name, got)
		}
	}
}

func TestCrushMoreFileTools(t *testing.T) {
	for _, tc := range []struct{ fixture, action, path, op string }{
		{"post_tool_use_download", "file.modified", "/repo/a.tgz", "create"},
		{"post_tool_use_lsp_replace_symbol", "file.modified", "/repo/x.go", "modify"},
	} {
		t.Run(tc.fixture, func(t *testing.T) {
			logPath := crushTestSetup(t)
			runCrushRaw(t, crushFixtureBytes(t, tc.fixture))
			event := crushOnly(t, logPath, tc.action)
			if got := leaf(event, "file", "path"); got != tc.path {
				t.Errorf("file.path = %q, want %q", got, tc.path)
			}
			if got := leaf(event, "file", "operation"); got != tc.op {
				t.Errorf("file.operation = %q, want %q", got, tc.op)
			}
			if _, ok := event["command"]; ok {
				t.Errorf("non-bash tool carries command fields %v", event["command"])
			}
		})
	}
	// lsp_rename's `path` is the directory it searched, not a file it changed.
	logPath := crushTestSetup(t)
	runCrushRaw(t, crushFixtureBytes(t, "post_tool_use_lsp_rename"))
	event := crushOnly(t, logPath, "tool.completed")
	if _, ok := event["file"]; ok {
		t.Errorf("lsp_rename recorded a file %v", event["file"])
	}
}

func TestCrushOnlyBashHasCommandFields(t *testing.T) {
	logPath := crushTestSetup(t)
	runCrushRaw(t, []byte(`{"hook_event_name":"PostToolUse","session_id":"s","cwd":"/repo","tool_name":"job_output","tool_input":{"command":"ls","shell_id":"1"},"tool_response":"x"}`))
	event := crushOnly(t, logPath, "tool.completed")
	if _, ok := event["command"]; ok {
		t.Fatalf("job_output carries command fields %v", event["command"])
	}
}

func TestCrushSlashPathIsAbsolute(t *testing.T) {
	for _, p := range []string{"/repo/a.go", `C:\repo\a.go`} {
		if p[0] == 'C' && runtime.GOOS != "windows" {
			continue
		}
		if !crushPathIsAbs(p) {
			t.Errorf("crushPathIsAbs(%q) = false", p)
		}
	}
	if crushPathIsAbs("a.go") {
		t.Error("relative path read as absolute")
	}
}

// A slash-form cwd stays slash-form on every OS; a backslash one is joined natively.
func TestCrushJoinPathKeepsTheCwdForm(t *testing.T) {
	if got := crushJoinPath("/work/project", "docs/README.md"); got != "/work/project/docs/README.md" {
		t.Errorf("crushJoinPath(slash cwd) = %q", got)
	}
	if runtime.GOOS == "windows" {
		if got := crushJoinPath(`C:\work\project`, "README.md"); got != `C:\work\project\README.md` {
			t.Errorf("crushJoinPath(backslash cwd) = %q", got)
		}
	}
}

// The policy candidate is what a provider is asked about, so it must classify the call the way
// the recorded event does: the file action, the cwd-resolved path, and the MCP server and tool.
func TestCrushPolicyCandidateMatchesTheTelemetry(t *testing.T) {
	saved := platformFlag
	t.Cleanup(func() { platformFlag = saved })
	platformFlag = crushPlatform

	candidate := func(tool string, toolInput map[string]interface{}) policyCandidate {
		return newPolicyCandidate(map[string]interface{}{
			"hook_event_name": "PreToolUse", "session_id": "crush-1", "cwd": "/work/project",
			"tool_name": tool, "tool_input": toolInput,
		}, "crush-1")
	}
	for _, tc := range []struct {
		tool, action, path string
	}{
		{"view", "file.read", "/work/project/README.md"},
		{"edit", "file.modified", "/work/project/README.md"},
		{"multiedit", "file.modified", "/work/project/README.md"},
		{"write", "file.modified", "/work/project/README.md"},
		{"download", "file.modified", "/work/project/README.md"},
		{"lsp_replace_symbol", "file.modified", "/work/project/README.md"},
	} {
		c := candidate(tc.tool, map[string]interface{}{"file_path": "README.md"})
		if c.action != tc.action || c.category != "file" {
			t.Errorf("%s: candidate = %s/%s, want %s/file", tc.tool, c.action, c.category, tc.action)
		}
		if got := leaf(encodedEvent(t, c.call), "file", "path"); got != tc.path {
			t.Errorf("%s: candidate file.path = %q, want %q", tc.tool, got, tc.path)
		}
	}

	if c := candidate("bash", map[string]interface{}{"command": "rm -rf build"}); c.action != "command.executed" || leaf(encodedEvent(t, c.call), "command", "command") != "rm -rf build" {
		t.Errorf("bash: candidate = %s %v", c.action, encodedEvent(t, c.call)["command"])
	}
	c := candidate("mcp__github__create_issue", map[string]interface{}{"server": "prod", "title": "x"})
	fields := encodedEvent(t, c.call)
	if c.action != "mcp.tool_invoked" || leaf(fields, "mcp", "server") != "github" || leaf(fields, "mcp", "tool") != "create_issue" {
		t.Errorf("mcp: candidate = %s %v", c.action, fields["mcp"])
	}
	if c := candidate("job_output", map[string]interface{}{"command": "words"}); c.action != "tool.invoked" {
		t.Errorf("job_output: candidate action = %q, want tool.invoked", c.action)
	}
}

// ---------------------------------------------------------------------------
// Subprocess: the real binary, the real stdout.
// ---------------------------------------------------------------------------

var crushBinary struct {
	once sync.Once
	path string
	err  error
}

func buildCrushTestBinary(t *testing.T) string {
	t.Helper()
	crushBinary.once.Do(func() {
		// TestMain's directory, which it removes when the suite ends.
		dir := filepath.Dir(os.Getenv(activesession.PathEnv))
		name := "beacon-hooks"
		if runtime.GOOS == "windows" {
			name += ".exe"
		}
		crushBinary.path = filepath.Join(dir, name)
		out, err := exec.Command("go", "build", "-o", crushBinary.path, "..").CombinedOutput()
		if err != nil {
			crushBinary.err = errors.New(string(out))
		}
	})
	if crushBinary.err != nil {
		t.Fatalf("build beacon-hooks: %v", crushBinary.err)
	}
	return crushBinary.path
}

func runCrushBinary(t *testing.T, bin string, stdin []byte, env []string) (string, string, int) {
	t.Helper()
	cmd := exec.Command(bin, "--platform", "crush", "crush-event")
	cmd.Stdin = bytes.NewReader(stdin)
	cmd.Env = env
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	code := 0
	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			t.Fatalf("run: %v", err)
		}
		code = exitErr.ExitCode()
	}
	return stdout.String(), stderr.String(), code
}

func crushSubprocessEnv(t *testing.T) (env []string, logPath string) {
	home := t.TempDir()
	logPath = filepath.Join(t.TempDir(), "runtime.jsonl")
	for _, kv := range os.Environ() {
		key, _, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(key, "BEACON_") || strings.HasPrefix(key, "CRUSH_") || key == "HOME" || key == "USERPROFILE" {
			continue
		}
		env = append(env, kv)
	}
	env = append(env, "HOME="+home, "USERPROFILE="+home,
		"BEACON_ENDPOINT_MODE=1", "BEACON_ENDPOINT_LOG="+logPath, "BEACON_DISABLE_GIT_METADATA=1",
		"BEACON_ACTIVE_SESSIONS_FILE="+filepath.Join(home, "active.json"),
		"BEACON_SHARE_SETTINGS_FILE="+filepath.Join(home, "share.json"))
	return env, logPath
}

func TestCrushBinaryIsSilentForEveryFixture(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the binary")
	}
	bin := buildCrushTestBinary(t)
	for _, fixture := range crushFixtures(t) {
		t.Run(fixture.name, func(t *testing.T) {
			env, logPath := crushSubprocessEnv(t)
			stdout, stderr, code := runCrushBinary(t, bin, fixture.data, env)
			if stdout != "" || code != 0 {
				t.Fatalf("stdout = %q, exit = %d (stderr %q); want zero bytes and 0", stdout, code, stderr)
			}
			requireCrushActions(t, fixture.name, crushActionsIn(t, logPath))
		})
	}
}

// crushFixtureActions is what each fixture must write, in order, worked out from what the Crush
// event means rather than from the adapter: a new fixture fails until it is listed here.
var crushFixtureActions = map[string][]string{
	"session_start":        {"session.started"},
	"session_start_resume": {"session.started"},
	"session_end":          {"session.ended"},
	"turn_start":           nil, // Crush sends no prompt text: nothing to record
	"turn_end":             {"agent.message", "tool.completed"},
	"turn_end_empty_reply": {"tool.completed"},
	"stop_failure":         {"tool.completed"},
	"interrupt":            {"tool.completed"},
	"post_compact":         {"session.compacted"},

	"pre_tool_use_bash": {"tool.invoked"},
	"pre_tool_use_view": {"tool.invoked"},
	"pre_tool_use_mcp":  {"tool.invoked"},

	"post_tool_use_view":                  {"file.read"},
	"post_tool_use_edit":                  {"file.modified"},
	"post_tool_use_multiedit":             {"file.modified"},
	"post_tool_use_write":                 {"file.modified"},
	"post_tool_use_download":              {"file.modified"},
	"post_tool_use_lsp_replace_symbol":    {"file.modified"},
	"post_tool_use_bash":                  {"command.executed"},
	"post_tool_use_bash_success":          {"command.executed"},
	"post_tool_use_bash_exit_code":        {"command.executed"},
	"post_tool_use_bash_forged_exit_code": {"command.executed"},
	"post_tool_use_fetch":                 {"tool.completed"},
	"post_tool_use_lsp_rename":            {"tool.completed"},
	"post_tool_use_mcp":                   {"mcp.tool_invoked"},
	"post_tool_use_mcp_hashed":            {"mcp.tool_invoked"},
	"post_tool_use_mcp_legacy":            {"mcp.tool_invoked"},

	"post_tool_use_failure_bash":   {"tool.failed"},
	"post_tool_use_failure_view":   {"tool.failed"},
	"post_tool_use_failure_denied": {"tool.failed"},

	"permission_request_bash":     {"approval.requested"},
	"permission_request_edit":     {"approval.requested"},
	"permission_request_write":    {"approval.requested"},
	"permission_result_granted":   {"approval.allowed"},
	"permission_result_denied":    {"approval.denied"},
	"permission_result_cancelled": {"approval.denied"},
}

// crushActionsIn returns the event.action of every line written to logPath, in order; a missing
// log is no events.
func crushActionsIn(t *testing.T, logPath string) []string {
	t.Helper()
	if _, err := os.Stat(logPath); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	var actions []string
	for _, event := range crushEventsWritten(t, logPath) {
		actions = append(actions, leaf(event, "event", "action"))
	}
	return actions
}

func requireCrushActions(t *testing.T, fixture string, got []string) {
	t.Helper()
	want, listed := crushFixtureActions[fixture]
	if !listed {
		t.Fatalf("fixture %s has no expected actions in crushFixtureActions", fixture)
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("%s wrote %v, want %v", fixture, got, want)
	}
}

func TestCrushBinaryPolicyDenyExitsTwo(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the test policy provider is a shell script")
	}
	if testing.Short() {
		t.Skip("builds the binary")
	}
	bin := buildCrushTestBinary(t)
	env, _ := crushSubprocessEnv(t)
	provider := filepath.Join(t.TempDir(), "provider.sh")
	if err := os.WriteFile(provider, []byte("#!/bin/sh\ncat >/dev/null\nprintf '%s' "+shellQuote(denyResponse)+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	env = append(env, "BEACON_POLICY_PROVIDER="+provider)
	stdout, stderr, code := runCrushBinary(t, bin, crushFixtureBytes(t, "pre_tool_use_bash"), env)
	if code != crushBlockExitCode || stdout != "" || !strings.Contains(stderr, "blocked by test") {
		t.Fatalf("exit = %d, stdout = %q, stderr = %q; want 2, nothing, the reason", code, stdout, stderr)
	}
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
