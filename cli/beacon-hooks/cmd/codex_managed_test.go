package cmd

import (
	"fmt"
	"github.com/spf13/cobra"
	"os"
	"path/filepath"
	"testing"
)

const managedTestLog = "/var/log/beacon-agent/runtime.jsonl"

// writeManagedCodexHooks writes a managed Codex hooks file whose Beacon entries run binary, and
// points the hooks binary at it.
func writeManagedCodexHooks(t *testing.T, binary string) {
	t.Helper()
	writeManagedCodexHooksTo(t, binary, managedTestLog)
}

// writeManagedCodexHooksTo is writeManagedCodexHooks with entries that write to log.
func writeManagedCodexHooksTo(t *testing.T, binary, log string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "hooks.json")
	command := func(sub string) string {
		return fmt.Sprintf("'%s' --platform codex --log '%s' --config '/etc/beacon/config.json' %s", binary, log, sub)
	}
	text := fmt.Sprintf(`{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":%q}]}],"Stop":[{"hooks":[{"type":"command","command":%q}]}],"SubagentStart":[{"hooks":[{"type":"command","command":%q}]}],"SubagentStop":[{"hooks":[{"type":"command","command":%q}]}]}}`,
		command("codex-session-context"), command("codex-assistant-response"), command("subagent-start"), command("subagent-stop"))
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	prev, prevOwned := codexManagedHooksPath, ownedByAdministrators
	codexManagedHooksPath = func() string { return path }
	// The test's file is its own; take it for one an administrator owns.
	ownedByAdministrators = func(string) bool { return true }
	t.Cleanup(func() { codexManagedHooksPath, ownedByAdministrators = prev, prevOwned })
}

// fakeHooksBinary writes an executable file standing in for a hooks binary.
func fakeHooksBinary(t *testing.T, name string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name, "beacon-hooks")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

// runningAs makes this run take itself for the hooks binary at path, writing to the log and config
// the managed entries name.
func runningAs(t *testing.T, path string) {
	t.Helper()
	t.Setenv("BEACON_ENDPOINT_LOG", managedTestLog)
	t.Setenv("BEACON_ENDPOINT_CONFIG", "/etc/beacon/config.json")
	prev := ownHookBinary
	ownHookBinary = func() string { return resolvedBinaryPath(path) }
	t.Cleanup(func() { ownHookBinary = prev })
}

// A person's own copy of a Beacon Codex hook writes nothing when the managed copy runs it too, so
// the session and the reply are recorded once.
func TestCodexUserHookStandsDownForTheManagedCopy(t *testing.T) {
	system := fakeHooksBinary(t, "system")
	writeManagedCodexHooks(t, system)
	runningAs(t, fakeHooksBinary(t, "home"))
	for _, sub := range []string{"codex-session-context", "codex-assistant-response", "subagent-start", "subagent-stop"} {
		if !duplicateOfManagedCodexHook(sub) {
			t.Fatalf("%s: a person's own run was not taken for a duplicate", sub)
		}
	}

	// The hook itself records nothing; without the managed copy it records the reply.
	for _, managed := range []bool{true, false} {
		if !managed {
			codexManagedHooksPath = func() string { return "" }
		}
		logPath := setupCursorCompatRun(t, "codex", "codex-assistant-response")
		if managed {
			writeManagedCodexHooksTo(t, system, logPath)
		}
		t.Setenv("BEACON_ENDPOINT_MODE", "1")
		t.Setenv("BEACON_DISABLE_GIT_METADATA", "1")
		runHookWithInput(t, runCodexAssistantResponse, codexStopPayload("done"))
		want := 1
		if managed {
			want = 0
		}
		if n := countEndpointEvents(t, logPath); n != want {
			t.Fatalf("managed=%v: wrote %d events, want %d", managed, n, want)
		}
	}
}

// The managed run itself records, and so does a person's own hook beside a managed entry whose
// binary is gone (an uninstall that could not edit the file): that entry records nothing.
func TestCodexHooksTheManagedCopyDoesNotCover(t *testing.T) {
	system := fakeHooksBinary(t, "system")
	writeManagedCodexHooks(t, system)
	runningAs(t, system)
	if duplicateOfManagedCodexHook("codex-assistant-response") {
		t.Fatal("the managed run took itself for a duplicate")
	}

	writeManagedCodexHooks(t, filepath.Join(t.TempDir(), "gone", "beacon-hooks"))
	runningAs(t, fakeHooksBinary(t, "home"))
	if duplicateOfManagedCodexHook("codex-assistant-response") {
		t.Fatal("a managed entry whose binary is gone silenced the person's own hook")
	}
}

// A person's user-mode endpoint beside the system one keeps its own Codex hooks: the managed copy
// writes only to the system log.
func TestCodexUserModeHookIsNotTheManagedCopysTwin(t *testing.T) {
	writeManagedCodexHooks(t, fakeHooksBinary(t, "system"))
	runningAs(t, fakeHooksBinary(t, "home"))
	t.Setenv("BEACON_ENDPOINT_LOG", "/home/alice/.beacon/endpoint/logs/runtime.jsonl")
	if duplicateOfManagedCodexHook("codex-assistant-response") {
		t.Fatal("a user-mode endpoint's hook stood down for the system endpoint's managed copy")
	}
	t.Setenv("BEACON_ENDPOINT_LOG", "/var/log/beacon-agent/runtime.jsonl")
	t.Setenv("BEACON_ENDPOINT_CONFIG", "/home/alice/.beacon/endpoint/config.json")
	if duplicateOfManagedCodexHook("codex-assistant-response") {
		t.Fatal("a hook with another endpoint's config stood down")
	}
	t.Setenv("BEACON_ENDPOINT_LOG", "")
	if duplicateOfManagedCodexHook("codex-assistant-response") {
		t.Fatal("a hook naming no log stood down")
	}
}

// A "managed" file no administrator owns is not the managed file: a person could otherwise forge
// one (on Windows, through the folder the environment names) to silence the real managed run.
func TestCodexManagedFileAnotherAccountOwnsSilencesNothing(t *testing.T) {
	writeManagedCodexHooks(t, fakeHooksBinary(t, "system"))
	runningAs(t, fakeHooksBinary(t, "home"))
	ownedByAdministrators = func(string) bool { return false }
	if duplicateOfManagedCodexHook("codex-assistant-response") || len(managedCodexHooksElsewhere("codex-session-context")) > 0 {
		t.Fatal("a managed file no administrator owns made a hook stand down")
	}
}

// Beside a user-mode endpoint, the person's own SessionStart hook still records its session but
// leaves adding approved memory to the managed copy, so the session gets it once.
func TestCodexUserModeSessionContextLeavesMemoryToTheManagedCopy(t *testing.T) {
	runningAs(t, fakeHooksBinary(t, "home"))
	for _, managed := range []bool{false, true} {
		if managed {
			writeManagedCodexHooks(t, fakeHooksBinary(t, "system"))
		}
		enableMemoryInject(t, "block")
		reply, logPath := startSession(t, "codex", runCodexSessionContext, "startup", t.TempDir())
		if got := reply["hookSpecificOutput"] != nil; got == managed {
			t.Fatalf("managed=%v: reply = %#v; the memory block must come from exactly one of the two hooks", managed, reply)
		}
		if n := len(endpointEvents(t, logPath)); n != 1 {
			t.Fatalf("managed=%v: recorded %d events, want the session context", managed, n)
		}
	}
}

// A subagent's start and stop are recorded once too, by the managed copy.
func TestCodexSubagentHookStandsDownForTheManagedCopy(t *testing.T) {
	writeManagedCodexHooks(t, fakeHooksBinary(t, "system"))
	for _, sub := range []*cobra.Command{subagentStartCmd, subagentStopCmd} {
		logPath := setupCursorCompatRun(t, "codex", sub.Use)
		runningAs(t, fakeHooksBinary(t, "home"))
		runHookWithRawInput(t, sub.Run, []byte(`{"session_id":"root","cwd":"/tmp","agent_id":"child","agent_type":"explorer"}`))
		for _, path := range []string{logPath, managedTestLog} {
			if _, err := os.Stat(path); err == nil {
				t.Fatalf("%s wrote %s beside the managed copy", sub.Use, path)
			}
		}
	}
}
