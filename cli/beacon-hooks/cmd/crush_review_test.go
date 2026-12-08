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

func TestCrushBashExitCodeOnlyFromCrushTrailer(t *testing.T) {
	logPath := crushTestSetup(t)
	runCrushRaw(t, crushFixtureBytes(t, "post_tool_use_bash_exit_code"))
	event := crushOnly(t, logPath, "command.executed")
	if got := mapChild(event, "command")["exit_code"]; got != float64(3) {
		t.Fatalf("command.exit_code = %v, want 3 from Crush's `Exit code 3`", got)
	}

	logPath = crushTestSetup(t)
	runCrushRaw(t, crushFixtureBytes(t, "post_tool_use_bash_success"))
	event = crushOnly(t, logPath, "command.executed")
	if got, ok := mapChild(event, "command")["exit_code"]; ok {
		t.Fatalf("command.exit_code = %v on success; Crush writes no status line, so it stays unset", got)
	}
}

func TestCrushExitCodeParser(t *testing.T) {
	for in, want := range map[string]int{
		"\nExit code 1\n\n<cwd>/repo</cwd>":                        1,
		"out\n\nboom\nExit code 127\n\n<cwd>/r</cwd>":              127,
		"hi\n\n\n<cwd>/repo</cwd>":                                 -1,
		"Exit code 2 was printed\n\n<cwd>/repo</cwd>":              -1,
		"\nExit code 0\n\n<cwd>/repo</cwd>":                        -1,
		"\nExit code 1":                                            -1,
		"\nCommand was aborted before completion\n\n<cwd>/r</cwd>": -1,
	} {
		got, ok := crushExitCode(in)
		if want < 0 && ok || want >= 0 && (!ok || got != want) {
			t.Errorf("crushExitCode(%q) = %d,%v; want %d", in, got, ok, want)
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
			if fixture.name != "turn_start" {
				if _, err := os.Stat(logPath); err != nil {
					t.Fatalf("nothing logged: %v (stderr %q)", err, stderr)
				}
			}
		})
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
