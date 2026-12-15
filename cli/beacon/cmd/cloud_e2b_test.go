package cmd

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
)

// Every hook must mark the session as an E2B cloud run: without BEACON_ORIGIN=cloud the shuttle
// never uploads, and without the provider the object is named claude_code_web.
func TestRenderE2BHooksMarkEveryCommandAsAnE2BRun(t *testing.T) {
	hooks := decodeClaudeHooks(t, renderE2BHooks("/opt/beacon/bin/beacon-hooks", "/tmp/beacon/runtime.jsonl"))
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
					"BEACON_RUN_PROVIDER=e2b",
					"BEACON_RUN_EPHEMERAL=true",
					e2bRunID,
					"BEACON_ENDPOINT_LOG=/tmp/beacon/runtime.jsonl",
					"/opt/beacon/bin/beacon-hooks --platform claude ",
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
func TestE2BHooksResolveTheRunIDInTheShell(t *testing.T) {
	testenv.RequirePOSIXExecutableFixtures(t)
	fake := filepath.Join(t.TempDir(), "beacon-hooks")
	script := "#!/bin/sh\nprintf '%s|%s|%s' \"$BEACON_RUN_ID\" \"$BEACON_ORIGIN\" \"$BEACON_RUN_PROVIDER\"\n"
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	hooks := decodeClaudeHooks(t, renderE2BHooks(fake, "/tmp/beacon/runtime.jsonl"))
	command := hooks.Hooks["Stop"][0].Hooks[0].Command

	for _, tc := range []struct {
		name string
		env  []string
		want string
	}{
		{"sandbox", []string{"E2B_SANDBOX_ID=igfh6shw9it9o7erif6qk"}, "igfh6shw9it9o7erif6qk|cloud|e2b"},
		{"run id set by the caller", []string{"BEACON_RUN_ID=nightly-42", "E2B_SANDBOX_ID=igfh6shw9it9o7erif6qk"}, "nightly-42|cloud|e2b"},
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

// E2B empties /tmp when it boots a built template, so the binary must live outside it and
// /tmp/beacon must be made again at boot.
func TestRenderE2BSetupInstallsHooksForEveryAccount(t *testing.T) {
	got, err := renderE2BSetup("v1.3.71")
	if err != nil {
		t.Fatalf("render e2b setup: %v", err)
	}
	for _, want := range []string{
		`BEACON_VERSION="v1.3.71"`,
		"\nset -euo pipefail\n",
		"\nmkdir -p /tmp/beacon /opt/beacon/bin\n",
		`tar --no-same-owner -xzf "/tmp/beacon/${ARCHIVE}" -C /opt/beacon/bin beacon-hooks`,
		"chmod 1777 /tmp/beacon",
		"chmod 0755 /opt/beacon/bin /opt/beacon/bin/beacon-hooks",
		"mkdir -p \"$(dirname /etc/tmpfiles.d/beacon.conf)\"\necho 'd /tmp/beacon 1777 root root -' > /etc/tmpfiles.d/beacon.conf\n",
		"umask 022",
		"cat > " + e2bHooksDropIn + " <<'" + cloudHooksDelimiter + "'",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("rendered setup missing %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "/tmp/beacon/bin") {
		t.Fatalf("E2B setup installs into /tmp, which E2B empties at boot:\n%s", got)
	}
	if strings.Contains(got, ".claude/settings") {
		t.Fatalf("setup must not write a user's own Claude settings:\n%s", got)
	}
	for _, other := range []string{"modal", "daytona"} {
		if strings.Contains(strings.ToLower(got), other) {
			t.Fatalf("E2B setup carries %s text:\n%s", other, got)
		}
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
	if want := renderE2BHooks("/opt/beacon/bin/beacon-hooks", "/tmp/beacon/runtime.jsonl"); body[:end+1] != want {
		t.Fatalf("drop-in body differs from the rendered hooks:\n%s\nwant\n%s", body[:end+1], want)
	}
}

func TestRenderE2BSetupIsValidBash(t *testing.T) {
	testenv.RequirePOSIXExecutableFixtures(t)
	testenv.RequireCommands(t, "bash")
	got, err := renderE2BSetup("v1.3.71")
	if err != nil {
		t.Fatalf("render e2b setup: %v", err)
	}
	check := exec.Command("bash", "-n")
	check.Stdin = strings.NewReader(got)
	if out, err := check.CombinedOutput(); err != nil {
		t.Fatalf("bash -n rejects the setup script: %v\n%s", err, out)
	}
}
