package cmd

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func writeManagedCopilotHooks(t *testing.T, binary, logPath, configPath string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "policy.d", "beacon-copilot.json")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	cmdFor := func(sub string) string {
		return fmt.Sprintf("'%s' --platform copilot --log '%s' --config '%s' %s", binary, logPath, configPath, sub)
	}
	text := fmt.Sprintf(`{
  "version": 1,
  "hooks": {
    "SessionStart": [{"type":"command","command":%q}],
    "SessionEnd": [{"type":"command","command":%q}],
    "UserPromptSubmit": [{"type":"command","command":%q,"timeoutSec":30}],
    "PreToolUse": [{"type":"command","command":%q}],
    "PostToolUse": [{"type":"command","command":%q}],
    "PostToolUseFailure": [{"type":"command","command":%q}],
    "SubagentStart": [{"type":"command","command":%q}],
    "SubagentStop": [{"type":"command","command":%q}],
    "Stop": [{"type":"command","command":%q,"timeoutSec":45}]
  }
}`,
		cmdFor("session-start"),
		cmdFor("session-end"),
		cmdFor("prompt-submit"),
		cmdFor("pre-tool"),
		cmdFor("post-tool"),
		cmdFor("post-tool"),
		cmdFor("subagent-start"),
		cmdFor("subagent-stop"),
		cmdFor("stop"),
	)
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	prevPath, prevOwned := copilotManagedHooksPath, ownedByAdministrators
	copilotManagedHooksPath = func() string { return path }
	ownedByAdministrators = func(string) bool { return true }
	t.Cleanup(func() { copilotManagedHooksPath, ownedByAdministrators = prevPath, prevOwned })
	return path
}

// Under Copilot CLI, a user or VS Code copy of a Beacon hook stands down when an
// administrator-owned policy.d drop-in runs the same subcommand for the same endpoint, while the
// managed policy run itself never stands down.
func TestCopilotManagedPolicyHookDeduplicatesUserAndVSCodeRuns(t *testing.T) {
	system, home := fakeHooksBinary(t, "system"), fakeHooksBinary(t, "home")
	logPath := setupCursorCompatRun(t, "copilot", "pre-tool")
	cfgPath := filepath.Join(t.TempDir(), "system-config.json")
	policyPath := writeManagedCopilotHooks(t, system, logPath, cfgPath)
	t.Setenv("BEACON_ENDPOINT_MODE", "1")
	t.Setenv("BEACON_DISABLE_GIT_METADATA", "1")
	t.Setenv("COPILOT_CLI", "1")
	t.Setenv("COPILOT_HOOK_DIR", filepath.Dir(policyPath))

	payload := map[string]interface{}{
		"hook_event_name": "PreToolUse",
		"session_id":      "copilot-managed-s1",
		"tool_name":       "bash",
		"tool_input":      map[string]interface{}{"command": "echo hi"},
		"cwd":             t.TempDir(),
	}

	// Managed policy run always records.
	runningAs(t, system)
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)
	t.Setenv("BEACON_ENDPOINT_CONFIG", cfgPath)
	runHookWithInput(t, runPreTool, payload)
	if n := countEndpointEvents(t, logPath); n != 1 {
		t.Fatalf("managed policy run wrote %d events, want 1", n)
	}

	// Un-refreshed user ~/.copilot/hooks/beacon-copilot.json run under Copilot CLI stands down.
	runningAs(t, home)
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)
	t.Setenv("BEACON_ENDPOINT_CONFIG", cfgPath)
	runHookWithInput(t, runPreTool, payload)
	if n := countEndpointEvents(t, logPath); n != 1 {
		t.Fatalf("user copilot hook beside managed policy wrote %d total events, want 1", n)
	}

	// VS Code ~/.copilot/hooks/beacon.json loaded by Copilot CLI also stands down.
	platformFlag = "vscode"
	runHookWithInput(t, runPreTool, payload)
	if n := countEndpointEvents(t, logPath); n != 1 {
		t.Fatalf("vscode hook under Copilot CLI beside managed policy wrote %d total events, want 1", n)
	}
}

// A policy.d file NOT owned by administrators never silences any run, and VS Code's own
// non-Copilot-CLI sessions are never suppressed by Copilot CLI's policy.d.
func TestCopilotManagedPolicyGuardIgnoresUnownedFileAndVSCodeSessions(t *testing.T) {
	system, home := fakeHooksBinary(t, "system"), fakeHooksBinary(t, "home")
	logPath := setupCursorCompatRun(t, "copilot", "pre-tool")
	cfgPath := filepath.Join(t.TempDir(), "system-config.json")
	policyPath := writeManagedCopilotHooks(t, system, logPath, cfgPath)
	payload := map[string]interface{}{"hook_event_name": "PreToolUse", "session_id": "s-unowned"}

	// Unowned policy file must never suppress.
	t.Setenv("COPILOT_CLI", "1")
	t.Setenv("COPILOT_HOOK_DIR", filepath.Dir(policyPath))
	ownedByAdministrators = func(string) bool { return false }
	runningAs(t, home)
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)
	t.Setenv("BEACON_ENDPOINT_CONFIG", cfgPath)
	if duplicateOfManagedCopilotHook("pre-tool", payload) {
		t.Fatal("policy file not owned by administrators suppressed a run")
	}

	// Non-Copilot-CLI session (VS Code) must never be suppressed even with an admin-owned policy.d.
	ownedByAdministrators = func(string) bool { return true }
	t.Setenv("COPILOT_CLI", "")
	t.Setenv("COPILOT_HOOK_DIR", "")
	if duplicateOfManagedCopilotHook("pre-tool", payload) {
		t.Fatal("Copilot CLI policy.d suppressed a non-Copilot-CLI (VS Code) session")
	}
}
