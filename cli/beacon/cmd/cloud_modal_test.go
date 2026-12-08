package cmd

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
)

type renderedClaudeHooks struct {
	Hooks map[string][]struct {
		Matcher string `json:"matcher"`
		Hooks   []struct {
			Command string `json:"command"`
		} `json:"hooks"`
	} `json:"hooks"`
}

func decodeClaudeHooks(t *testing.T, text string) renderedClaudeHooks {
	t.Helper()
	var hooks renderedClaudeHooks
	if err := json.Unmarshal([]byte(text), &hooks); err != nil {
		t.Fatalf("decode rendered hooks: %v\n%s", err, text)
	}
	return hooks
}

// Every hook must mark the session as a Modal cloud run: without BEACON_ORIGIN=cloud the shuttle
// never uploads, and without the provider the object is named claude_code_web.
func TestRenderModalHooksMarkEveryCommandAsAModalRun(t *testing.T) {
	hooks := decodeClaudeHooks(t, renderModalHooks("/tmp/beacon/bin/beacon-hooks", "/tmp/beacon/runtime.jsonl"))
	for _, event := range []string{"SessionStart", "UserPromptSubmit", "PreToolUse", "PostToolUse", "Stop", "SessionEnd"} {
		if len(hooks.Hooks[event]) == 0 {
			t.Fatalf("no %s hook", event)
		}
	}
	for event, groups := range hooks.Hooks {
		for _, group := range groups {
			for _, hook := range group.Hooks {
				for _, want := range []string{
					"BEACON_ORIGIN=cloud",
					"BEACON_RUN_PROVIDER=modal",
					"BEACON_RUN_EPHEMERAL=true",
					modalRunID,
					"BEACON_ENDPOINT_LOG=/tmp/beacon/runtime.jsonl",
					"/tmp/beacon/bin/beacon-hooks --platform claude ",
				} {
					if !strings.Contains(hook.Command, want) {
						t.Fatalf("%s hook %q is missing %q", event, hook.Command, want)
					}
				}
			}
		}
	}
}

// The run id comes from the shell that runs the hook, so run a hook command the way Claude Code
// does and see what beacon-hooks would be given.
func TestModalHooksResolveTheRunIDInTheShell(t *testing.T) {
	testenv.RequirePOSIXExecutableFixtures(t)
	fake := filepath.Join(t.TempDir(), "beacon-hooks")
	script := "#!/bin/sh\nprintf '%s|%s|%s' \"$BEACON_RUN_ID\" \"$BEACON_ORIGIN\" \"$BEACON_RUN_PROVIDER\"\n"
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	hooks := decodeClaudeHooks(t, renderModalHooks(fake, "/tmp/beacon/runtime.jsonl"))
	command := hooks.Hooks["Stop"][0].Hooks[0].Command

	for _, tc := range []struct {
		name string
		env  []string
		want string
	}{
		{"sandbox", []string{"MODAL_SANDBOX_ID=sb-123", "MODAL_TASK_ID=ta-456"}, "sb-123|cloud|modal"},
		{"function", []string{"MODAL_TASK_ID=ta-456"}, "ta-456|cloud|modal"},
		{"run id set by the image", []string{"BEACON_RUN_ID=nightly-7", "MODAL_SANDBOX_ID=sb-123"}, "nightly-7|cloud|modal"},
	} {
		cmd := exec.Command("/bin/sh", "-c", command)
		cmd.Env = append([]string{"PATH=/usr/bin:/bin"}, tc.env...)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%s: run hook: %v", tc.name, err)
		}
		if string(out) != tc.want {
			t.Fatalf("%s: beacon-hooks got %q, want %q", tc.name, out, tc.want)
		}
	}
}

func TestRenderModalSetupInstallsHooksForEveryAccount(t *testing.T) {
	got, err := renderModalSetup("v1.3.71")
	if err != nil {
		t.Fatalf("render modal setup: %v", err)
	}
	for _, want := range []string{
		`BEACON_VERSION="v1.3.71"`,
		// Root owns the binary every hook runs, not the uid stored in the release archive.
		`tar --no-same-owner -xzf "/tmp/beacon/${ARCHIVE}" -C /tmp/beacon/bin beacon-hooks`,
		"chmod 1777 /tmp/beacon",
		"chmod 0755 /tmp/beacon/bin /tmp/beacon/bin/beacon-hooks",
		// Another account must read the drop-in under a hardened image's umask.
		"umask 022",
		"cat > " + modalHooksDropIn + " <<'" + cloudHooksDelimiter + "'",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("rendered setup missing %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, ".claude/settings") {
		t.Fatalf("setup must not write a user's own Claude settings:\n%s", got)
	}
	opening := "<<'" + cloudHooksDelimiter + "'\n"
	start := strings.Index(got, opening)
	if start < 0 {
		t.Fatalf("no quoted hooks here-document in:\n%s", got)
	}
	body := got[start+len(opening):]
	end := strings.Index(body, "\n"+cloudHooksDelimiter+"\n")
	if end < 0 {
		t.Fatalf("hooks here-document never closes:\n%s", got)
	}
	if want := renderModalHooks("/tmp/beacon/bin/beacon-hooks", "/tmp/beacon/runtime.jsonl"); body[:end+1] != want {
		t.Fatalf("drop-in body differs from the rendered hooks:\n%s\nwant\n%s", body[:end+1], want)
	}
}

func TestRenderModalSetupIsValidBash(t *testing.T) {
	testenv.RequirePOSIXExecutableFixtures(t)
	testenv.RequireCommands(t, "bash")
	got, err := renderModalSetup("v1.3.71")
	if err != nil {
		t.Fatalf("render modal setup: %v", err)
	}
	check := exec.Command("bash", "-n")
	check.Stdin = strings.NewReader(got)
	if out, err := check.CombinedOutput(); err != nil {
		t.Fatalf("bash -n rejects the setup script: %v\n%s", err, out)
	}
}
