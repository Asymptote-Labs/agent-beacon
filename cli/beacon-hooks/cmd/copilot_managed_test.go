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
		return fmt.Sprintf("'%s' --platform copilot --log '%s' --config '%s' --managed %s", binary, logPath, configPath, sub)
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

// Under Copilot CLI, a user, repo, or VS Code copy of a Beacon hook stands down — even when it
// invokes the exact same system hooks binary as the policy.d drop-in — while the managed policy
// run itself NEVER stands down (not even when a user-level ~/.copilot/hooks/beacon.json exists).
func TestCopilotManagedPolicyHookDeduplicatesUserAndVSCodeRuns(t *testing.T) {
	system := fakeHooksBinary(t, "system")
	logPath := setupCursorCompatRun(t, "copilot", "pre-tool")
	cfgPath := filepath.Join(t.TempDir(), "system-config.json")
	policyPath := writeManagedCopilotHooks(t, system, logPath, cfgPath)

	// Plant a user-level ~/.copilot/hooks/beacon.json running the SAME system binary. Previously
	// isDuplicateCopilotRun could mistake the managed run for a project hook and silence it.
	copilotHome := filepath.Join(t.TempDir(), ".copilot")
	userHooksDir := filepath.Join(copilotHome, "hooks")
	if err := os.MkdirAll(userHooksDir, 0o755); err != nil {
		t.Fatal(err)
	}
	userVSCodeCmd := fmt.Sprintf("'%s' --platform vscode --log '%s' --config '%s' pre-tool", system, logPath, cfgPath)
	userVSCodeJSON := fmt.Sprintf(`{"hooks":{"PreToolUse":[{"type":"command","command":%q}]}}`, userVSCodeCmd)
	if err := os.WriteFile(filepath.Join(userHooksDir, "beacon.json"), []byte(userVSCodeJSON), 0o644); err != nil {
		t.Fatal(err)
	}

	t.Setenv("COPILOT_HOME", copilotHome)
	t.Setenv("BEACON_ENDPOINT_MODE", "1")
	t.Setenv("BEACON_DISABLE_GIT_METADATA", "1")
	t.Setenv("COPILOT_CLI", "1")

	payload := map[string]interface{}{
		"hook_event_name": "PreToolUse",
		"session_id":      "copilot-managed-s1",
		"tool_name":       "bash",
		"tool_input":      map[string]interface{}{"command": "echo hi"},
		"cwd":             t.TempDir(),
	}

	// Managed policy run (--managed + policy.d COPILOT_HOOK_DIR) ALWAYS records, even with a
	// user-level beacon.json present, and marks the session so sibling user/repo/VS Code runs yield.
	setupHookConfigDirs(t)
	prevManaged := managedFlag
	t.Cleanup(func() { managedFlag = prevManaged })
	managedFlag = true
	t.Setenv("COPILOT_HOOK_DIR", filepath.Dir(policyPath))
	runningAs(t, system)
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)
	t.Setenv("BEACON_ENDPOINT_CONFIG", cfgPath)
	runHookWithInput(t, runPreTool, payload)
	if n := countEndpointEvents(t, logPath); n != 1 {
		t.Fatalf("managed policy run wrote %d events, want 1", n)
	}

	// User ~/.copilot/hooks/beacon-copilot.json running the SAME system binary (without --managed
	// and from the user hooks dir) stands down cleanly under Copilot CLI once managed ran.
	managedFlag = false
	t.Setenv("COPILOT_HOOK_DIR", userHooksDir)
	runningAs(t, system)
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)
	t.Setenv("BEACON_ENDPOINT_CONFIG", cfgPath)
	runHookWithInput(t, runPreTool, payload)
	if n := countEndpointEvents(t, logPath); n != 1 {
		t.Fatalf("shared-binary user copilot hook beside managed policy wrote %d total events, want 1", n)
	}

	// Repo .github/hooks/beacon-copilot.json running the SAME system binary also stands down.
	t.Setenv("COPILOT_HOOK_DIR", filepath.Join(t.TempDir(), ".github", "hooks"))
	runHookWithInput(t, runPreTool, payload)
	if n := countEndpointEvents(t, logPath); n != 1 {
		t.Fatalf("shared-binary repo copilot hook beside managed policy wrote %d total events, want 1", n)
	}

	// VS Code ~/.copilot/hooks/beacon.json loaded by Copilot CLI also stands down.
	platformFlag = "vscode"
	t.Setenv("COPILOT_HOOK_DIR", userHooksDir)
	runHookWithInput(t, runPreTool, payload)
	if n := countEndpointEvents(t, logPath); n != 1 {
		t.Fatalf("vscode hook under Copilot CLI beside managed policy wrote %d total events, want 1", n)
	}

	// Older Copilot CLI that does NOT load policy.d: for a brand-new session where no managed
	// policy.d hook ever ran, the user copy must NOT stand down and MUST record the event.
	platformFlag = "copilot"
	olderPayload := map[string]interface{}{
		"hook_event_name": "PreToolUse",
		"session_id":      "copilot-older-cli-no-policy",
		"tool_name":       "bash",
		"tool_input":      map[string]interface{}{"command": "echo older"},
		"cwd":             t.TempDir(),
	}
	t.Setenv("COPILOT_HOOK_DIR", userHooksDir)
	runningAs(t, system)
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)
	t.Setenv("BEACON_ENDPOINT_CONFIG", cfgPath)
	runHookWithInput(t, runPreTool, olderPayload)
	if n := countEndpointEvents(t, logPath); n != 2 {
		t.Fatalf("older Copilot CLI without policy.d execution wrote %d total events, want 2", n)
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

	// Unowned policy file must never suppress (even from a user hooks dir).
	t.Setenv("COPILOT_CLI", "1")
	t.Setenv("COPILOT_HOOK_DIR", filepath.Join(t.TempDir(), ".copilot", "hooks"))
	ownedByAdministrators = func(string) bool { return false }
	runningAs(t, home)
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)
	t.Setenv("BEACON_ENDPOINT_CONFIG", cfgPath)
	if duplicateOfManagedCopilotHook("pre-tool", payload) {
		t.Fatal("policy file not owned by administrators suppressed a run")
	}
	_ = policyPath

	// Non-Copilot-CLI session (VS Code) must never be suppressed even with an admin-owned policy.d.
	ownedByAdministrators = func(string) bool { return true }
	t.Setenv("COPILOT_CLI", "")
	t.Setenv("COPILOT_HOOK_DIR", "")
	if duplicateOfManagedCopilotHook("pre-tool", payload) {
		t.Fatal("Copilot CLI policy.d suppressed a non-Copilot-CLI (VS Code) session")
	}
}
