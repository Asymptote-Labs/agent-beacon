package hooks

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
)

func managedCursorFixture(t *testing.T) (hooksPath, binaryPath string) {
	t.Helper()
	dir := t.TempDir()
	hooksPath = filepath.Join(dir, "Cursor", "hooks.json")
	binaryPath = filepath.Join(dir, "system", "hooks", "beacon-hooks")
	t.Cleanup(ReplaceCursorManagedForTests(hooksPath, binaryPath))
	return hooksPath, binaryPath
}

func managedGrokFixture(t *testing.T) (hooksPath, binaryPath string) {
	t.Helper()
	dir := t.TempDir()
	hooksPath = filepath.Join(dir, "grok", "managed_config.toml")
	binaryPath = filepath.Join(dir, "system", "hooks", "beacon-hooks")
	t.Cleanup(ReplaceGrokManagedForTests(hooksPath, binaryPath))
	return hooksPath, binaryPath
}

func TestInstallCursorManagedPreservesAdminHooksAndRunsE2E(t *testing.T) {
	hooksPath, binaryPath := managedCursorFixture(t)
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")

	// Pre-populate an enterprise fail-closed admin hook to verify preservation.
	if err := os.MkdirAll(filepath.Dir(hooksPath), 0o755); err != nil {
		t.Fatal(err)
	}
	adminJSON := `{"version":1,"hooks":{"beforeShellExecution":[{"command":"/opt/corp/block.sh","failClosed":true}]}}`
	if err := os.WriteFile(hooksPath, []byte(adminJSON), 0o644); err != nil {
		t.Fatal(err)
	}

	status, err := InstallCursorManaged(logPath)
	if err != nil {
		t.Fatalf("InstallCursorManaged: %v", err)
	}
	if !status.Installed || !status.Managed || status.HooksJSONPath != hooksPath || status.BinaryPath != binaryPath {
		t.Fatalf("unexpected Cursor managed status: %+v", status)
	}
	if st := CursorManagedHookStatus(); !st.Installed || !st.Managed {
		t.Fatalf("CursorManagedHookStatus = %+v", st)
	}
	gotPath, binaries, err := CursorManagedHookBinaries()
	if err != nil || gotPath != hooksPath || len(binaries) != 1 || binaries[0] != binaryPath {
		t.Fatalf("CursorManagedHookBinaries = (%q, %v, %v)", gotPath, binaries, err)
	}

	// Execute real embedded beacon-hooks commands written into Cursor's enterprise hooks.json.
	if runtime.GOOS != "windows" {
		data, err := os.ReadFile(hooksPath)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(data), `"failClosed":true`) && !strings.Contains(string(data), `"failClosed": true`) {
			t.Fatalf("admin failClosed hook lost: %s", data)
		}
		parsed, err := parseCursorHooksBytes(data)
		if err != nil {
			t.Fatal(err)
		}
		runEvent := func(event string, payload map[string]any) {
			t.Helper()
			var command string
			for _, raw := range parsed.hooks[event] {
				if c := cursorHookCommand(raw); isEndpointHook(c) {
					command = c
					break
				}
			}
			if command == "" {
				t.Fatalf("enterprise hooks.json missing Beacon command for %q", event)
			}
			raw, _ := json.Marshal(payload)
			cmd := exec.Command("sh", "-c", command)
			cmd.Stdin = strings.NewReader(string(raw))
			cmd.Env = append(os.Environ(), "BEACON_DISABLE_GIT_METADATA=1")
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("Cursor hook %s failed: %v\n%s", event, err, out)
			}
		}
		cwd := t.TempDir()
		runEvent("sessionStart", map[string]any{"hook_event_name": "sessionStart", "conversation_id": "cursor-e2e-1", "workspace_roots": []string{cwd}})
		runEvent("beforeSubmitPrompt", map[string]any{"hook_event_name": "beforeSubmitPrompt", "conversation_id": "cursor-e2e-1", "prompt": "cursor managed e2e", "workspace_roots": []string{cwd}})
		runEvent("preToolUse", map[string]any{"hook_event_name": "preToolUse", "conversation_id": "cursor-e2e-1", "tool_name": "Shell", "tool_input": map[string]any{"command": "echo cursor-ok"}, "workspace_roots": []string{cwd}})
		runEvent("stop", map[string]any{"hook_event_name": "stop", "conversation_id": "cursor-e2e-1", "status": "completed", "workspace_roots": []string{cwd}})

		logBytes, err := os.ReadFile(logPath)
		if err != nil {
			t.Fatal(err)
		}
		seen := map[string]bool{}
		for _, line := range strings.Split(strings.TrimSpace(string(logBytes)), "\n") {
			var ev map[string]any
			if err := json.Unmarshal([]byte(line), &ev); err != nil {
				t.Fatalf("invalid jsonl: %v", err)
			}
			eventObj, _ := ev["event"].(map[string]any)
			seen[eventObj["action"].(string)] = true
			harnessObj, _ := ev["harness"].(map[string]any)
			if harnessObj["name"] != "cursor" {
				t.Fatalf("harness.name = %v, want cursor", harnessObj["name"])
			}
		}
		for _, want := range []string{"session.started", "prompt.submitted", "approval.allowed", "tool.completed"} {
			if !seen[want] {
				t.Fatalf("missing Cursor E2E action %q in %v", want, seen)
			}
		}
	}

	// Uninstall preserves the admin hook and strips only Beacon's entries.
	if _, err := UninstallCursorManaged(); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(hooksPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(after), "/opt/corp/block.sh") || strings.Contains(string(after), "beacon-hooks") {
		t.Fatalf("unexpected file after uninstall:\n%s", after)
	}

	// User-level InstallCursor removes redundant ~/.cursor/hooks.json under managed and keeps user-mode separate.
	if _, err := InstallCursorManaged(logPath); err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	testenv.SetHome(t, home)
	userHooks := filepath.Join(home, ".cursor", "hooks.json")
	if err := os.MkdirAll(filepath.Dir(userHooks), 0o755); err != nil {
		t.Fatal(err)
	}
	userSt, err := InstallCursor(CursorOptions{Level: LevelUser, LogPath: logPath, UserMode: true})
	if err != nil {
		t.Fatal(err)
	}
	if !userSt.Managed || !userSt.Installed {
		t.Fatalf("InstallCursor under managed = %+v", userSt)
	}
	userOnlyLog := filepath.Join(t.TempDir(), "user-only.jsonl")
	userOnlySt, err := InstallCursor(CursorOptions{Level: LevelUser, LogPath: userOnlyLog, UserMode: true})
	if err != nil {
		t.Fatal(err)
	}
	if userOnlySt.Managed {
		t.Fatalf("user-mode Cursor took managed status: %+v", userOnlySt)
	}
	if !CursorUserHooksWriteTo(userHooks, userOnlyLog) {
		t.Fatal("CursorUserHooksWriteTo = false for user-mode Cursor hooks")
	}
}

func TestInstallGrokManagedPreservesAdminTOMLAndRunsE2E(t *testing.T) {
	hooksPath, binaryPath := managedGrokFixture(t)
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")

	// Pre-populate admin TOML settings & custom policy hook.
	if err := os.MkdirAll(filepath.Dir(hooksPath), 0o755); err != nil {
		t.Fatal(err)
	}
	adminTOML := "allow_managed_hooks_only = true\n\n[[hooks.PreToolUse]]\nmatcher = \"Bash\"\nhooks = [\n  { type = \"command\", command = \"/opt/corp/grok-guard.sh\", timeout = 5 },\n]\n"
	if err := os.WriteFile(hooksPath, []byte(adminTOML), 0o644); err != nil {
		t.Fatal(err)
	}

	status, err := InstallGrokManaged(logPath)
	if err != nil {
		t.Fatalf("InstallGrokManaged: %v", err)
	}
	if !status.Installed || !status.Managed || status.HooksPath != hooksPath || status.BinaryPath != binaryPath {
		t.Fatalf("unexpected Grok managed status: %+v", status)
	}
	// Re-installing is idempotent and preserves admin settings.
	if _, err := InstallGrokManaged(logPath); err != nil {
		t.Fatalf("second InstallGrokManaged: %v", err)
	}
	if st := GrokManagedHookStatus(); !st.Installed || !st.Managed {
		t.Fatalf("GrokManagedHookStatus = %+v", st)
	}
	gotPath, binaries, err := GrokManagedHookBinaries()
	if err != nil || gotPath != hooksPath || len(binaries) != 1 || binaries[0] != binaryPath {
		t.Fatalf("GrokManagedHookBinaries = (%q, %v, %v)", gotPath, binaries, err)
	}

	// Execute real embedded beacon-hooks commands parsed straight out of managed_config.toml!
	if runtime.GOOS != "windows" {
		data, err := os.ReadFile(hooksPath)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(data), "allow_managed_hooks_only = true") || !strings.Contains(string(data), "/opt/corp/grok-guard.sh") {
			t.Fatalf("admin TOML settings lost:\n%s", data)
		}
		cmdsBySub, err := beaconGrokManagedCommands(string(data))
		if err != nil {
			t.Fatal(err)
		}
		runSub := func(sub, grokEnvEvent, pascalEvent string, payload map[string]any) {
			t.Helper()
			if len(cmdsBySub[sub]) == 0 {
				t.Fatalf("managed_config.toml missing Beacon command for %q", sub)
			}
			payload["hookEventName"] = grokEnvEvent
			payload["hook_event_name"] = pascalEvent
			raw, _ := json.Marshal(payload)
			cmd := exec.Command("sh", "-c", cmdsBySub[sub][0])
			cmd.Stdin = strings.NewReader(string(raw))
			cmd.Env = append(os.Environ(),
				"GROK_HOOK_EVENT="+grokEnvEvent,
				"BEACON_DISABLE_GIT_METADATA=1",
			)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("Grok hook %s failed: %v\n%s", sub, err, out)
			}
		}
		cwd := t.TempDir()
		runSub("session-start", "session_start", "SessionStart", map[string]any{"sessionId": "grok-e2e-1", "cwd": cwd})
		runSub("prompt-submit", "user_prompt_submit", "UserPromptSubmit", map[string]any{"sessionId": "grok-e2e-1", "prompt": "grok managed e2e", "cwd": cwd})
		runSub("pre-tool", "pre_tool_use", "PreToolUse", map[string]any{"sessionId": "grok-e2e-1", "toolName": "run_terminal_command", "toolInput": map[string]any{"command": "echo grok-ok"}, "cwd": cwd})
		runSub("session-end", "session_end", "SessionEnd", map[string]any{"sessionId": "grok-e2e-1", "cwd": cwd})

		logBytes, err := os.ReadFile(logPath)
		if err != nil {
			t.Fatal(err)
		}
		seen := map[string]bool{}
		for _, line := range strings.Split(strings.TrimSpace(string(logBytes)), "\n") {
			var ev map[string]any
			if err := json.Unmarshal([]byte(line), &ev); err != nil {
				t.Fatalf("invalid jsonl: %v", err)
			}
			eventObj, _ := ev["event"].(map[string]any)
			seen[eventObj["action"].(string)] = true
			harnessObj, _ := ev["harness"].(map[string]any)
			if harnessObj["name"] != "grok" {
				t.Fatalf("harness.name = %v, want grok", harnessObj["name"])
			}
		}
		for _, want := range []string{"session.started", "prompt.submitted", "tool.invoked", "session.ended"} {
			if !seen[want] {
				t.Fatalf("missing Grok E2E action %q in %v (log:\n%s)", want, seen, logBytes)
			}
		}
	}

	// Uninstall strips only Beacon's [[hooks.*]] blocks and keeps admin TOML verbatim.
	if _, err := UninstallGrokManaged(); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(hooksPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(after), "allow_managed_hooks_only = true") || !strings.Contains(string(after), "/opt/corp/grok-guard.sh") {
		t.Fatalf("admin TOML lost on uninstall:\n%s", after)
	}
	if strings.Contains(string(after), "beacon-hooks") {
		t.Fatalf("Beacon hook left behind after uninstall:\n%s", after)
	}

	// With no admin settings, uninstall removes the empty file cleanly.
	_ = os.Remove(hooksPath)
	if _, err := InstallGrokManaged(logPath); err != nil {
		t.Fatal(err)
	}
	if _, err := UninstallGrokManaged(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(hooksPath); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("empty managed_config.toml was not removed: %v", err)
	}
}
