package cmd

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func writeManagedCursorHooks(t *testing.T, binary, logPath, configPath string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "Cursor", "hooks.json")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	cmdFor := func(sub string) string {
		return fmt.Sprintf("'%s' --platform cursor --log '%s' --config '%s' --managed %s", binary, logPath, configPath, sub)
	}
	text := fmt.Sprintf(`{
  "version": 1,
  "hooks": {
    "sessionStart": [{"command": %q}],
    "beforeSubmitPrompt": [{"command": %q, "timeout": 30}],
    "preToolUse": [{"command": %q, "matcher": "Write|Edit|MultiEdit|Shell|MCP"}],
    "postToolUse": [{"command": %q}],
    "stop": [{"command": %q}]
  }
}`, cmdFor("session-start"), cmdFor("prompt-submit"), cmdFor("pre-tool"), cmdFor("post-tool"), cmdFor("stop"))
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	prevPath, prevOwned := cursorManagedHooksPath, ownedByAdministrators
	cursorManagedHooksPath = func() string { return path }
	ownedByAdministrators = func(string) bool { return true }
	t.Cleanup(func() { cursorManagedHooksPath, ownedByAdministrators = prevPath, prevOwned })
	return path
}

func TestCursorManagedHooksDeduplicateUserAndClaudeRuns(t *testing.T) {
	system, home := fakeHooksBinary(t, "system"), fakeHooksBinary(t, "home")
	logPath := setupCursorCompatRun(t, "cursor", "pre-tool")
	cfgPath := filepath.Join(t.TempDir(), "system-config.json")
	writeManagedCursorHooks(t, system, logPath, cfgPath)
	t.Setenv("BEACON_ENDPOINT_MODE", "1")
	t.Setenv("BEACON_DISABLE_GIT_METADATA", "1")

	payload := map[string]interface{}{
		"hook_event_name": "preToolUse",
		"conversation_id": "cursor-managed-s1",
		"tool_name":       "Shell",
		"tool_input":      map[string]interface{}{"command": "ls"},
		"workspace_roots": []interface{}{t.TempDir()},
	}

	// Managed enterprise run (--managed) always records.
	prevManaged := managedFlag
	t.Cleanup(func() { managedFlag = prevManaged })
	managedFlag = true
	runningAs(t, system)
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)
	t.Setenv("BEACON_ENDPOINT_CONFIG", cfgPath)
	runHookWithInput(t, runPreTool, payload)
	if n := countEndpointEvents(t, logPath); n != 1 {
		t.Fatalf("managed Cursor run wrote %d events, want 1", n)
	}

	// Un-refreshed user ~/.cursor/hooks.json copy running the SAME system binary (without
	// --managed) stands down cleanly.
	managedFlag = false
	runningAs(t, system)
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)
	t.Setenv("BEACON_ENDPOINT_CONFIG", cfgPath)
	runHookWithInput(t, runPreTool, payload)
	if n := countEndpointEvents(t, logPath); n != 1 {
		t.Fatalf("shared-binary user Cursor copy beside enterprise hooks wrote %d total events, want 1", n)
	}

	// Un-refreshed user ~/.cursor/hooks.json copy running a separate home binary also stands down.
	runningAs(t, home)
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)
	t.Setenv("BEACON_ENDPOINT_CONFIG", cfgPath)
	runHookWithInput(t, runPreTool, payload)
	if n := countEndpointEvents(t, logPath); n != 1 {
		t.Fatalf("user Cursor copy beside enterprise hooks wrote %d total events, want 1", n)
	}

	// Claude Code hook carrying a Cursor payload also stands down when managed enterprise Cursor
	// hooks cover the event, matcher, and endpoint.
	prevUser := cursorUserHooksPath
	cursorUserHooksPath = func() string { return filepath.Join(t.TempDir(), "absent.json") }
	t.Cleanup(func() { cursorUserHooksPath = prevUser })
	if !cursorRecordsThisHook("pre-tool", payload) {
		t.Fatal("cursorRecordsThisHook did not recognize active managed enterprise Cursor hooks")
	}

	// A user-mode endpoint feeding a DIFFERENT log/config must NOT stand down just because a
	// system managed Cursor file exists.
	t.Setenv("BEACON_ENDPOINT_LOG", filepath.Join(t.TempDir(), "user-runtime.jsonl"))
	if cursorRecordsThisHook("pre-tool", payload) {
		t.Fatal("cursorRecordsThisHook suppressed a user-mode Claude hook for a managed entry feeding a different log")
	}
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)

	// Unowned enterprise file must NEVER suppress.
	ownedByAdministrators = func(string) bool { return false }
	if duplicateOfManagedCursorHook("pre-tool", payload) {
		t.Fatal("enterprise hooks file not owned by administrators suppressed a run")
	}
}

func writeManagedGrokTOML(t *testing.T, binary, logPath, configPath string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "grok", "managed_config.toml")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	cmdFor := func(sub string) string {
		return fmt.Sprintf("'%s' --platform grok --log '%s' --config '%s' --managed %s", binary, logPath, configPath, sub)
	}
	text := fmt.Sprintf(`allow_managed_hooks_only = false

[[hooks.PreToolUse]]
hooks = [
  { type = "command", command = %q, timeout = 10 },
]
`, cmdFor("pre-tool"))
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	prevPath, prevOwned := grokManagedHooksPath, ownedByAdministrators
	grokManagedHooksPath = func() string { return path }
	ownedByAdministrators = func(string) bool { return true }
	t.Cleanup(func() { grokManagedHooksPath, ownedByAdministrators = prevPath, prevOwned })
	return path
}

func TestGrokManagedHooksDeduplicateUserAndCompatRuns(t *testing.T) {
	system, home := fakeHooksBinary(t, "system"), fakeHooksBinary(t, "home")
	logPath := setupCursorCompatRun(t, "grok", "pre-tool")
	cfgPath := filepath.Join(t.TempDir(), "system-config.json")
	writeManagedGrokTOML(t, system, logPath, cfgPath)
	t.Setenv("BEACON_ENDPOINT_MODE", "1")
	t.Setenv("BEACON_DISABLE_GIT_METADATA", "1")
	t.Setenv("GROK_HOOK_EVENT", "pre_tool_use")

	payload := map[string]interface{}{
		"hookEventName":   "pre_tool_use",
		"hook_event_name": "PreToolUse",
		"sessionId":       "grok-managed-s1",
		"toolName":        "run_terminal_command",
		"toolInput":       map[string]interface{}{"command": "echo ok"},
		"cwd":             t.TempDir(),
	}

	// Managed /etc/grok/managed_config.toml run (--managed) always records.
	prevManaged := managedFlag
	t.Cleanup(func() { managedFlag = prevManaged })
	managedFlag = true
	runningAs(t, system)
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)
	t.Setenv("BEACON_ENDPOINT_CONFIG", cfgPath)
	runHookWithInput(t, runPreTool, payload)
	if n := countEndpointEvents(t, logPath); n != 1 {
		t.Fatalf("managed Grok run wrote %d events, want 1", n)
	}

	// Un-refreshed user ~/.grok/hooks/beacon-endpoint.json copy running the SAME system binary
	// (without --managed) stands down cleanly.
	managedFlag = false
	runningAs(t, system)
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)
	t.Setenv("BEACON_ENDPOINT_CONFIG", cfgPath)
	runHookWithInput(t, runPreTool, payload)
	if n := countEndpointEvents(t, logPath); n != 1 {
		t.Fatalf("shared-binary user Grok copy beside managed_config.toml wrote %d total events, want 1", n)
	}

	// Un-refreshed user ~/.grok/hooks/beacon-endpoint.json copy running a separate home binary also stands down.
	runningAs(t, home)
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)
	t.Setenv("BEACON_ENDPOINT_CONFIG", cfgPath)
	runHookWithInput(t, runPreTool, payload)
	if n := countEndpointEvents(t, logPath); n != 1 {
		t.Fatalf("user Grok copy beside managed_config.toml wrote %d total events, want 1", n)
	}

	// Compat path: Claude hook invoked under Grok also recognizes managed_config.toml for the same
	// endpoint, and does NOT stand down for a user-mode endpoint writing to a different log.
	prevHome := grokHomeDir
	grokHomeDir = func() string { return t.TempDir() }
	t.Cleanup(func() { grokHomeDir = prevHome })
	if !grokRecordsThisHook("pre-tool") {
		t.Fatal("grokRecordsThisHook did not recognize active /etc/grok/managed_config.toml")
	}
	t.Setenv("BEACON_ENDPOINT_LOG", filepath.Join(t.TempDir(), "user-runtime.jsonl"))
	if grokRecordsThisHook("pre-tool") {
		t.Fatal("grokRecordsThisHook suppressed a user-mode Claude hook for a managed entry feeding a different log")
	}
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)

	// Unowned managed_config.toml must NEVER suppress.
	ownedByAdministrators = func(string) bool { return false }
	if duplicateOfManagedGrokHook("pre-tool", payload) {
		t.Fatal("managed_config.toml not owned by administrators suppressed a run")
	}
}
