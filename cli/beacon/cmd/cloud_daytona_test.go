package cmd

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
)

// Every hook must mark the session as a Daytona cloud run: without BEACON_ORIGIN=cloud the shuttle
// never uploads, and without the provider the object is named claude_code_web.
func TestRenderDaytonaHooksMarkEveryCommandAsADaytonaRun(t *testing.T) {
	hooks := decodeClaudeHooks(t, renderDaytonaHooks("/tmp/beacon/bin/beacon-hooks", "/tmp/beacon/runtime.jsonl"))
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
					"BEACON_RUN_PROVIDER=daytona",
					"BEACON_RUN_EPHEMERAL=true",
					daytonaRunID,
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
func TestDaytonaHooksResolveTheRunIDInTheShell(t *testing.T) {
	testenv.RequirePOSIXExecutableFixtures(t)
	fake := filepath.Join(t.TempDir(), "beacon-hooks")
	script := "#!/bin/sh\nprintf '%s|%s|%s' \"$BEACON_RUN_ID\" \"$BEACON_ORIGIN\" \"$BEACON_RUN_PROVIDER\"\n"
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	hooks := decodeClaudeHooks(t, renderDaytonaHooks(fake, "/tmp/beacon/runtime.jsonl"))
	command := hooks.Hooks["Stop"][0].Hooks[0].Command

	for _, tc := range []struct {
		name string
		env  []string
		want string
	}{
		{"sandbox", []string{"DAYTONA_SANDBOX_ID=00000000-0000-4000-8000-000000000000"}, "00000000-0000-4000-8000-000000000000|cloud|daytona"},
		{"sandbox id set after create", []string{"BEACON_RUN_ID=sbx_example-us-east-1", "DAYTONA_SANDBOX_ID=00000000-0000-4000-8000-000000000000"}, "sbx_example-us-east-1|cloud|daytona"},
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

func TestRenderDaytonaSetupInstallsHooksForEveryAccount(t *testing.T) {
	got, err := renderDaytonaSetup("v1.3.71")
	if err != nil {
		t.Fatalf("render daytona setup: %v", err)
	}
	for _, want := range []string{
		`BEACON_VERSION="v1.3.71"`,
		"\nset -euo pipefail\n",
		`tar --no-same-owner -xzf "/tmp/beacon/${ARCHIVE}" -C /tmp/beacon/bin beacon-hooks`,
		"chmod 1777 /tmp/beacon",
		"chmod 0755 /tmp/beacon/bin /tmp/beacon/bin/beacon-hooks",
		"umask 022",
		"cat > " + daytonaHooksDropIn + " <<'" + cloudHooksDelimiter + "'",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("rendered setup missing %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, ".claude/settings") {
		t.Fatalf("setup must not write a user's own Claude settings:\n%s", got)
	}
	if strings.Contains(strings.ToLower(got), "modal") {
		t.Fatalf("Daytona setup carries Modal text:\n%s", got)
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
	if want := renderDaytonaHooks("/tmp/beacon/bin/beacon-hooks", "/tmp/beacon/runtime.jsonl"); body[:end+1] != want {
		t.Fatalf("drop-in body differs from the rendered hooks:\n%s\nwant\n%s", body[:end+1], want)
	}
}

func TestRenderDaytonaSetupIsValidBash(t *testing.T) {
	testenv.RequirePOSIXExecutableFixtures(t)
	testenv.RequireCommands(t, "bash")
	got, err := renderDaytonaSetup("v1.3.71")
	if err != nil {
		t.Fatalf("render daytona setup: %v", err)
	}
	check := exec.Command("bash", "-n")
	check.Stdin = strings.NewReader(got)
	if out, err := check.CombinedOutput(); err != nil {
		t.Fatalf("bash -n rejects the setup script: %v\n%s", err, out)
	}
}
