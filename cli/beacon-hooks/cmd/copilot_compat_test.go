package cmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon-hooks/internal/logging"
)

func setupCopilotCompatTest(t *testing.T) (logPath, binPath, copilotHooksFile, vscodeHooksFile string) {
	t.Helper()
	dir := t.TempDir()
	logPath = filepath.Join(dir, "runtime.jsonl")
	binPath = filepath.Join(dir, "beacon-hooks")
	if err := os.WriteFile(binPath, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	copilotHooksFile = filepath.Join(dir, "beacon-copilot.json")
	vscodeHooksFile = filepath.Join(dir, "beacon.json")

	oldOwn := ownHookBinary
	oldCopilotPath := copilotUserHooksPath
	oldVSCodePath := vscodeUserHooksPath
	oldRunsOnWindows := copilotCompatRunsOnWindows
	oldPlatform := platformFlag
	oldHookCmd := hookCommand
	oldRunner := hookRunner
	t.Cleanup(func() {
		hookRunner = oldRunner
		ownHookBinary = oldOwn
		copilotUserHooksPath = oldCopilotPath
		vscodeUserHooksPath = oldVSCodePath
		copilotCompatRunsOnWindows = oldRunsOnWindows
		platformFlag = oldPlatform
		hookCommand = oldHookCmd
		logging.SuppressEndpointEvents(false)
	})

	ownHookBinary = func() string { return resolvedBinaryPath(binPath) }
	copilotUserHooksPath = func() string { return copilotHooksFile }
	vscodeUserHooksPath = func() string { return vscodeHooksFile }
	copilotCompatRunsOnWindows = false
	hookRunner = func() (string, []string) { return "", nil }
	t.Setenv("BEACON_ENDPOINT_MODE", "1")
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)
	for _, key := range []string{"COPILOT_CLI", "COPILOT_HOOK_DIR", "COPILOT_PROJECT_DIR", "VSCODE_PID", "VSCODE_CWD", "VSCODE_IPC_HOOK_CLI", "AI_AGENT"} {
		t.Setenv(key, "")
	}
	return logPath, binPath, copilotHooksFile, vscodeHooksFile
}

func writeCopilotStyleHooksFile(t *testing.T, path, binPath, logPath, platform string) {
	t.Helper()
	doc := map[string]interface{}{
		"version": 1,
		"hooks": map[string]interface{}{
			"PreToolUse": []map[string]interface{}{
				{"type": "command", "command": binPath + " --platform " + platform + " --log " + logPath + " pre-tool"},
			},
			"UserPromptSubmit": []map[string]interface{}{
				{"type": "command", "command": binPath + " --platform " + platform + " --log " + logPath + " prompt-submit"},
			},
		},
	}
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func runPreToolWithInput(t *testing.T, platform, payload string) {
	t.Helper()
	platformFlag = platform
	hookCommand = "pre-tool"
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.WriteString(payload); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	oldStdin := os.Stdin
	os.Stdin = r
	t.Cleanup(func() {
		os.Stdin = oldStdin
		_ = r.Close()
	})
	runPreTool(nil, nil)
}

func readEventHarnesses(t *testing.T, logPath string) []string {
	t.Helper()
	data, err := os.ReadFile(logPath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var ev struct {
			Harness struct {
				Name string `json:"name"`
			} `json:"harness"`
		}
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("parse event %q: %v", line, err)
		}
		out = append(out, ev.Harness.Name)
	}
	return out
}

func TestCopilotCompatVSCodeHookRelabelsWhenRunByCopilotCLIWithoutCopilotHooks(t *testing.T) {
	logPath, _, _, _ := setupCopilotCompatTest(t)
	t.Setenv("COPILOT_CLI", "1")
	t.Setenv("COPILOT_HOOK_DIR", "/home/u/.copilot/hooks")

	runPreToolWithInput(t, "vscode", `{"hook_event_name":"PreToolUse","session_id":"s1","tool_name":"Bash","tool_input":{"command":"echo hi"}}`)
	got := readEventHarnesses(t, logPath)
	if len(got) != 1 || got[0] != "copilot_cli" {
		t.Fatalf("recorded harnesses = %v, want [copilot_cli]", got)
	}
}

func TestCopilotCompatDeduplicatesWhenBothHookFilesInstalled(t *testing.T) {
	t.Run("copilot cli run suppresses vscode hook file", func(t *testing.T) {
		logPath, binPath, copilotFile, vscodeFile := setupCopilotCompatTest(t)
		writeCopilotStyleHooksFile(t, copilotFile, binPath, logPath, "copilot")
		writeCopilotStyleHooksFile(t, vscodeFile, binPath, logPath, "vscode")

		t.Setenv("COPILOT_CLI", "1")
		t.Setenv("COPILOT_HOOK_DIR", "/home/u/.copilot/hooks")
		// Even when launched inside VS Code's integrated terminal.
		t.Setenv("VSCODE_IPC_HOOK_CLI", "/tmp/vscode.sock")

		payload := `{"hook_event_name":"PreToolUse","session_id":"s2","tool_name":"Bash","tool_input":{"command":"echo hi"}}`
		runPreToolWithInput(t, "vscode", payload)
		runPreToolWithInput(t, "copilot", payload)

		got := readEventHarnesses(t, logPath)
		if len(got) != 1 || got[0] != "copilot_cli" {
			t.Fatalf("recorded harnesses = %v, want single [copilot_cli]", got)
		}
	})

	t.Run("vscode run suppresses copilot hook file", func(t *testing.T) {
		logPath, binPath, copilotFile, vscodeFile := setupCopilotCompatTest(t)
		writeCopilotStyleHooksFile(t, copilotFile, binPath, logPath, "copilot")
		writeCopilotStyleHooksFile(t, vscodeFile, binPath, logPath, "vscode")

		t.Setenv("VSCODE_PID", "1234")
		// Inherited COPILOT_CLI without COPILOT_HOOK_DIR must not fool VS Code attribution.
		t.Setenv("COPILOT_CLI", "1")

		payload := `{"hook_event_name":"PreToolUse","sessionId":"s3","tool_name":"readFile","tool_input":{"path":"a.go"}}`
		runPreToolWithInput(t, "copilot", payload)
		runPreToolWithInput(t, "vscode", payload)

		got := readEventHarnesses(t, logPath)
		if len(got) != 1 || got[0] != "vscode_copilot" {
			t.Fatalf("recorded harnesses = %v, want single [vscode_copilot]", got)
		}
	})
}

func TestCopilotCompatCopilotHookRelabelsWhenRunByVSCodeWithoutVSCodeHooks(t *testing.T) {
	logPath, _, _, _ := setupCopilotCompatTest(t)
	t.Setenv("VSCODE_PID", "5678")

	runPreToolWithInput(t, "copilot", `{"hook_event_name":"PreToolUse","sessionId":"s4","tool_name":"readFile","tool_input":{"path":"a.go"}}`)
	got := readEventHarnesses(t, logPath)
	if len(got) != 1 || got[0] != "vscode_copilot" {
		t.Fatalf("recorded harnesses = %v, want [vscode_copilot]", got)
	}
}

func TestCopilotSessionIDIgnoresEventsJSONLBasename(t *testing.T) {
	input := map[string]interface{}{
		"session_id":      "b7324977-8d2e-43b0-b418-96a1252f4694",
		"transcript_path": "/home/u/.copilot/session-state/b7324977-8d2e-43b0-b418-96a1252f4694/events.jsonl",
	}
	if got := resolveSessionID(input, "copilot"); got != "b7324977-8d2e-43b0-b418-96a1252f4694" {
		t.Fatalf("resolveSessionID(copilot) = %q, want session UUID", got)
	}
}

func writeProjectCopilotHooksFile(t *testing.T, projectDir, filename, binPath, logPath, platform string) string {
	t.Helper()
	hooksDir := filepath.Join(projectDir, ".github", "hooks")
	if err := os.MkdirAll(hooksDir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(hooksDir, filename)
	writeCopilotStyleHooksFile(t, path, binPath, logPath, platform)
	return path
}

func makePreToolPayload(t *testing.T, sessionID, cwd string) string {
	t.Helper()
	payload := map[string]interface{}{
		"hook_event_name": "PreToolUse",
		"session_id":      sessionID,
		"tool_name":       "Bash",
		"tool_input":      map[string]interface{}{"command": "echo hi"},
	}
	if cwd != "" {
		payload["cwd"] = cwd
	}
	data, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestCopilotCompatDeduplicatesProjectScopeHooks(t *testing.T) {
	t.Run("both project hooks under cwd - copilot cli", func(t *testing.T) {
		logPath, binPath, _, _ := setupCopilotCompatTest(t)
		project := t.TempDir()
		writeProjectCopilotHooksFile(t, project, "beacon-copilot.json", binPath, logPath, "copilot")
		writeProjectCopilotHooksFile(t, project, "beacon.json", binPath, logPath, "vscode")

		t.Setenv("COPILOT_CLI", "1")
		t.Setenv("COPILOT_HOOK_DIR", filepath.Join(project, ".github", "hooks"))

		payload := makePreToolPayload(t, "proj-c1", project)
		runPreToolWithInput(t, "vscode", payload)
		runPreToolWithInput(t, "copilot", payload)

		got := readEventHarnesses(t, logPath)
		if len(got) != 1 || got[0] != "copilot_cli" {
			t.Fatalf("recorded harnesses = %v, want single [copilot_cli]", got)
		}
	})

	t.Run("both project hooks under cwd - vscode", func(t *testing.T) {
		logPath, binPath, _, _ := setupCopilotCompatTest(t)
		project := t.TempDir()
		writeProjectCopilotHooksFile(t, project, "beacon-copilot.json", binPath, logPath, "copilot")
		writeProjectCopilotHooksFile(t, project, "beacon.json", binPath, logPath, "vscode")

		t.Setenv("VSCODE_PID", "4242")

		payload := makePreToolPayload(t, "proj-v1", project)
		runPreToolWithInput(t, "copilot", payload)
		runPreToolWithInput(t, "vscode", payload)

		got := readEventHarnesses(t, logPath)
		if len(got) != 1 || got[0] != "vscode_copilot" {
			t.Fatalf("recorded harnesses = %v, want single [vscode_copilot]", got)
		}
	})

	t.Run("vscode subfolder workspace does not suppress on parent git root project hook", func(t *testing.T) {
		logPath, binPath, copilotUserFile, _ := setupCopilotCompatTest(t)
		repo := t.TempDir()
		if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o755); err != nil {
			t.Fatal(err)
		}
		subdir := filepath.Join(repo, "packages", "web")
		if err := os.MkdirAll(subdir, 0o755); err != nil {
			t.Fatal(err)
		}
		writeCopilotStyleHooksFile(t, copilotUserFile, binPath, logPath, "copilot")
		writeProjectCopilotHooksFile(t, repo, "beacon.json", binPath, logPath, "vscode")

		t.Setenv("VSCODE_PID", "4242")
		// VS Code opened packages/web, so it does not load <repo>/.github/hooks/beacon.json.
		// Only user-level beacon-copilot.json runs, so it must NOT be suppressed.
		payload := makePreToolPayload(t, "proj-sub", subdir)
		runPreToolWithInput(t, "copilot", payload)

		got := readEventHarnesses(t, logPath)
		if len(got) != 1 || got[0] != "vscode_copilot" {
			t.Fatalf("recorded harnesses = %v, want [vscode_copilot]", got)
		}
	})

	t.Run("vscode does not suppress user copilot hook on unproven project vscode hook", func(t *testing.T) {
		logPath, binPath, copilotUserFile, _ := setupCopilotCompatTest(t)
		project := t.TempDir()
		writeCopilotStyleHooksFile(t, copilotUserFile, binPath, logPath, "copilot")
		writeProjectCopilotHooksFile(t, project, "beacon.json", binPath, logPath, "vscode")

		t.Setenv("VSCODE_PID", "1111")
		// In an untrusted folder VS Code runs only the user beacon-copilot.json and skips
		// <project>/.github/hooks/beacon.json, so the user hook must NOT be suppressed.
		payload := makePreToolPayload(t, "untrusted-vs", project)
		runPreToolWithInput(t, "copilot", payload)

		got := readEventHarnesses(t, logPath)
		if len(got) != 1 || got[0] != "vscode_copilot" {
			t.Fatalf("recorded harnesses = %v, want [vscode_copilot]", got)
		}
	})

	t.Run("user copilot + project vscode in trusted vscode workspace deduplicates project hook", func(t *testing.T) {
		logPath, binPath, copilotUserFile, _ := setupCopilotCompatTest(t)
		project := t.TempDir()
		writeCopilotStyleHooksFile(t, copilotUserFile, binPath, logPath, "copilot")
		writeProjectCopilotHooksFile(t, project, "beacon.json", binPath, logPath, "vscode")

		t.Setenv("VSCODE_PID", "1111")
		// In a trusted workspace VS Code runs both user beacon-copilot.json and project beacon.json.
		// User beacon-copilot.json records as vscode_copilot, and project beacon.json is suppressed.
		payload := makePreToolPayload(t, "trusted-mix-vs", project)
		runPreToolWithInput(t, "copilot", payload)
		runPreToolWithInput(t, "vscode", payload)

		got := readEventHarnesses(t, logPath)
		if len(got) != 1 || got[0] != "vscode_copilot" {
			t.Fatalf("recorded harnesses = %v, want single [vscode_copilot]", got)
		}
	})
}

func TestCopilotCompatDeduplicatesMixedUserAndProjectHooks(t *testing.T) {
	t.Run("project copilot + user vscode under vscode", func(t *testing.T) {
		logPath, binPath, _, vscodeUserFile := setupCopilotCompatTest(t)
		project := t.TempDir()
		writeProjectCopilotHooksFile(t, project, "beacon-copilot.json", binPath, logPath, "copilot")
		writeCopilotStyleHooksFile(t, vscodeUserFile, binPath, logPath, "vscode")

		t.Setenv("VSCODE_PID", "1111")
		payload := makePreToolPayload(t, "mix-1", project)
		runPreToolWithInput(t, "copilot", payload)
		runPreToolWithInput(t, "vscode", payload)

		got := readEventHarnesses(t, logPath)
		if len(got) != 1 || got[0] != "vscode_copilot" {
			t.Fatalf("recorded harnesses = %v, want single [vscode_copilot]", got)
		}
	})

	t.Run("user copilot + project vscode under copilot cli", func(t *testing.T) {
		logPath, binPath, copilotUserFile, _ := setupCopilotCompatTest(t)
		project := t.TempDir()
		writeCopilotStyleHooksFile(t, copilotUserFile, binPath, logPath, "copilot")
		writeProjectCopilotHooksFile(t, project, "beacon.json", binPath, logPath, "vscode")

		t.Setenv("COPILOT_CLI", "1")
		t.Setenv("COPILOT_HOOK_DIR", filepath.Join(project, ".github", "hooks"))
		payload := makePreToolPayload(t, "mix-2", project)
		runPreToolWithInput(t, "vscode", payload)
		runPreToolWithInput(t, "copilot", payload)

		got := readEventHarnesses(t, logPath)
		if len(got) != 1 || got[0] != "copilot_cli" {
			t.Fatalf("recorded harnesses = %v, want single [copilot_cli]", got)
		}
	})

	t.Run("user vscode + project copilot in trusted copilot cli repo", func(t *testing.T) {
		for _, namesShell := range []bool{true, false} {
			logPath, binPath, _, vscodeUserFile := setupCopilotCompatTest(t)
			project := t.TempDir()
			writeProjectCopilotHooksFile(t, project, "beacon-copilot.json", binPath, logPath, "copilot")
			writeCopilotStyleHooksFile(t, vscodeUserFile, binPath, logPath, "vscode")

			t.Setenv("COPILOT_CLI", "1")
			payload := makePreToolPayload(t, "trusted-mix-cli", project)
			if namesShell {
				data, err := os.ReadFile(vscodeUserFile)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(vscodeUserFile, []byte(strings.ReplaceAll(string(data), `"command":"`, `"bash":"`)), 0o600); err != nil {
					t.Fatal(err)
				}
				// User beacon.json runs with COPILOT_HOOK_DIR = user dir and records as copilot_cli.
				t.Setenv("COPILOT_HOOK_DIR", filepath.Dir(vscodeUserFile))
				runPreToolWithInput(t, "vscode", payload)
			}
			// Without a shell field Copilot CLI refuses the user hook, so only the project hook runs,
			// and it must record.
			t.Setenv("COPILOT_HOOK_DIR", filepath.Join(project, ".github", "hooks"))
			runPreToolWithInput(t, "copilot", payload)

			got := readEventHarnesses(t, logPath)
			if len(got) != 1 || got[0] != "copilot_cli" {
				t.Fatalf("names shell %t: recorded harnesses = %v, want single [copilot_cli]", namesShell, got)
			}
		}
	})

	t.Run("unproven project copilot hook does not suppress user vscode hook under copilot cli", func(t *testing.T) {
		logPath, binPath, _, vscodeUserFile := setupCopilotCompatTest(t)
		project := t.TempDir()
		writeProjectCopilotHooksFile(t, project, "beacon-copilot.json", binPath, logPath, "copilot")
		writeCopilotStyleHooksFile(t, vscodeUserFile, binPath, logPath, "vscode")

		t.Setenv("COPILOT_CLI", "1")
		t.Setenv("COPILOT_HOOK_DIR", filepath.Dir(vscodeUserFile))
		// COPILOT_HOOK_DIR is the user hooks dir, not <project>/.github/hooks, so Copilot CLI
		// may not have loaded the project hook (e.g. untrusted folder). Do not suppress.
		payload := makePreToolPayload(t, "untrusted-cli", project)
		runPreToolWithInput(t, "vscode", payload)

		got := readEventHarnesses(t, logPath)
		if len(got) != 1 || got[0] != "copilot_cli" {
			t.Fatalf("recorded harnesses = %v, want [copilot_cli]", got)
		}
	})

	t.Run("project copilot in another repo does not suppress user vscode hook under copilot cli", func(t *testing.T) {
		logPath, binPath, _, vscodeUserFile := setupCopilotCompatTest(t)
		otherProject := t.TempDir()
		activeProject := t.TempDir()
		writeProjectCopilotHooksFile(t, otherProject, "beacon-copilot.json", binPath, logPath, "copilot")
		writeCopilotStyleHooksFile(t, vscodeUserFile, binPath, logPath, "vscode")

		t.Setenv("COPILOT_CLI", "1")
		t.Setenv("COPILOT_HOOK_DIR", filepath.Dir(vscodeUserFile))
		payload := makePreToolPayload(t, "mix-other", activeProject)
		runPreToolWithInput(t, "vscode", payload)

		got := readEventHarnesses(t, logPath)
		if len(got) != 1 || got[0] != "copilot_cli" {
			t.Fatalf("recorded harnesses = %v, want single [copilot_cli]", got)
		}
	})
}

func TestCopilotCompatWindowsPowerShellDedup(t *testing.T) {
	writeRawHooks := func(t *testing.T, path string, entry map[string]interface{}) {
		t.Helper()
		doc := map[string]interface{}{
			"version": 1,
			"hooks": map[string]interface{}{
				"PreToolUse": []map[string]interface{}{entry},
			},
		}
		data, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("powershell call-operator command field deduplicates on windows", func(t *testing.T) {
		logPath, binPath, copilotFile, _ := setupCopilotCompatTest(t)
		copilotCompatRunsOnWindows = true
		psCmd := "& '" + binPath + "' --platform copilot --log '" + logPath + "' pre-tool"
		writeRawHooks(t, copilotFile, map[string]interface{}{"type": "command", "command": psCmd})

		t.Setenv("COPILOT_CLI", "1")
		t.Setenv("COPILOT_HOOK_DIR", filepath.Dir(copilotFile))
		payload := makePreToolPayload(t, "win-1", "")
		runPreToolWithInput(t, "vscode", payload)
		runPreToolWithInput(t, "copilot", payload)

		got := readEventHarnesses(t, logPath)
		if len(got) != 1 || got[0] != "copilot_cli" {
			t.Fatalf("recorded harnesses = %v, want single [copilot_cli]", got)
		}
	})

	t.Run("explicit powershell and windows fields deduplicate on windows", func(t *testing.T) {
		logPath, binPath, copilotFile, vscodeFile := setupCopilotCompatTest(t)
		copilotCompatRunsOnWindows = true
		copilotPS := "& '" + binPath + "' --platform copilot --log '" + logPath + "' pre-tool"
		vscodeWin := "& '" + binPath + "' --platform vscode --log '" + logPath + "' pre-tool"
		writeRawHooks(t, copilotFile, map[string]interface{}{"type": "command", "powershell": copilotPS})
		writeRawHooks(t, vscodeFile, map[string]interface{}{"type": "command", "windows": vscodeWin})

		t.Setenv("VSCODE_PID", "9999")
		payload := makePreToolPayload(t, "win-2", "")
		runPreToolWithInput(t, "copilot", payload)
		runPreToolWithInput(t, "vscode", payload)

		got := readEventHarnesses(t, logPath)
		if len(got) != 1 || got[0] != "vscode_copilot" {
			t.Fatalf("recorded harnesses = %v, want single [vscode_copilot]", got)
		}
	})

	t.Run("bash-only entry does not suppress on windows", func(t *testing.T) {
		logPath, binPath, copilotFile, _ := setupCopilotCompatTest(t)
		copilotCompatRunsOnWindows = true
		bashCmd := "'" + binPath + "' --platform copilot --log '" + logPath + "' pre-tool"
		writeRawHooks(t, copilotFile, map[string]interface{}{"type": "command", "bash": bashCmd})

		t.Setenv("COPILOT_CLI", "1")
		t.Setenv("COPILOT_HOOK_DIR", filepath.Dir(copilotFile))
		payload := makePreToolPayload(t, "win-3", "")
		runPreToolWithInput(t, "vscode", payload)

		got := readEventHarnesses(t, logPath)
		if len(got) != 1 || got[0] != "copilot_cli" {
			t.Fatalf("recorded harnesses = %v, want single [copilot_cli] (bash-only entry must not suppress on Windows)", got)
		}
	})

	t.Run("windows mixed user vscode + project copilot does not suppress working project copilot hook", func(t *testing.T) {
		logPath, binPath, _, vscodeUserFile := setupCopilotCompatTest(t)
		copilotCompatRunsOnWindows = true
		project := t.TempDir()
		// User beacon.json was written by an older Beacon, quoted for bash (not executable in PowerShell).
		writeRawHooks(t, vscodeUserFile, map[string]interface{}{
			"type":    "command",
			"command": "'" + binPath + "' --platform vscode --log '" + logPath + "' pre-tool",
		})
		// Project beacon-copilot.json uses PowerShell syntax and is the only run that executes.
		projectHooksDir := filepath.Join(project, ".github", "hooks")
		if err := os.MkdirAll(projectHooksDir, 0o755); err != nil {
			t.Fatal(err)
		}
		writeRawHooks(t, filepath.Join(projectHooksDir, "beacon-copilot.json"), map[string]interface{}{
			"type":    "command",
			"command": "& '" + binPath + "' --platform copilot --log '" + logPath + "' pre-tool",
		})

		t.Setenv("COPILOT_CLI", "1")
		t.Setenv("COPILOT_HOOK_DIR", projectHooksDir)
		payload := makePreToolPayload(t, "win-mixed-cli", project)
		runPreToolWithInput(t, "copilot", payload)

		got := readEventHarnesses(t, logPath)
		if len(got) != 1 || got[0] != "copilot_cli" {
			t.Fatalf("recorded harnesses = %v, want single [copilot_cli]", got)
		}
	})

	t.Run("windows user hooks of one runtime + project hooks of the other record once", func(t *testing.T) {
		for _, tc := range []struct{ user, project, harness string }{
			{"copilot", "vscode", "vscode_copilot"},
			{"vscode", "copilot", "copilot_cli"},
		} {
			logPath, binPath, copilotUserFile, vscodeUserFile := setupCopilotCompatTest(t)
			copilotCompatRunsOnWindows = true
			project := t.TempDir()
			projectHooksDir := filepath.Join(project, ".github", "hooks")
			if err := os.MkdirAll(projectHooksDir, 0o755); err != nil {
				t.Fatal(err)
			}
			hook := func(platform string) map[string]interface{} {
				command := "& '" + binPath + "' --platform " + platform + " --log '" + logPath + "' pre-tool; exit $LASTEXITCODE"
				return map[string]interface{}{"type": "command", "command": command, "powershell": command}
			}
			payload := makePreToolPayload(t, "win-mixed-"+tc.user, project)
			if tc.user == "copilot" {
				writeRawHooks(t, copilotUserFile, hook("copilot"))
				writeRawHooks(t, filepath.Join(projectHooksDir, "beacon.json"), hook("vscode"))
				t.Setenv("VSCODE_PID", "9999")
				runPreToolWithInput(t, "copilot", payload)
				runPreToolWithInput(t, "vscode", payload)
			} else {
				writeRawHooks(t, vscodeUserFile, hook("vscode"))
				writeRawHooks(t, filepath.Join(projectHooksDir, "beacon-copilot.json"), hook("copilot"))
				t.Setenv("COPILOT_CLI", "1")
				t.Setenv("COPILOT_HOOK_DIR", filepath.Dir(vscodeUserFile))
				runPreToolWithInput(t, "vscode", payload)
				t.Setenv("COPILOT_HOOK_DIR", projectHooksDir)
				runPreToolWithInput(t, "copilot", payload)
			}
			if got := readEventHarnesses(t, logPath); len(got) != 1 || got[0] != tc.harness {
				t.Fatalf("user %s + project %s recorded %v, want one %s", tc.user, tc.project, got, tc.harness)
			}
		}
	})

	t.Run("windows user vscode hook copilot cli refuses does not hide the project copilot hook", func(t *testing.T) {
		logPath, binPath, _, vscodeUserFile := setupCopilotCompatTest(t)
		copilotCompatRunsOnWindows = true
		// As hooks/vscode.go writes it: no `powershell`, so Copilot CLI refuses it.
		writeRawHooks(t, vscodeUserFile, map[string]interface{}{
			"type":    "command",
			"command": "& '" + binPath + "' --platform vscode --log '" + logPath + "' pre-tool; exit $LASTEXITCODE",
		})
		t.Setenv("COPILOT_CLI", "1")
		t.Setenv("COPILOT_HOOK_DIR", filepath.Join(t.TempDir(), ".github", "hooks"))
		runPreToolWithInput(t, "copilot", makePreToolPayload(t, "win-refused", ""))
		if got := readEventHarnesses(t, logPath); len(got) != 1 || got[0] != "copilot_cli" {
			t.Fatalf("recorded harnesses = %v, want single [copilot_cli]", got)
		}
	})

	t.Run("windows bash-quoted user vscode hook does not hide the copilot hook", func(t *testing.T) {
		logPath, binPath, copilotUserFile, vscodeUserFile := setupCopilotCompatTest(t)
		copilotCompatRunsOnWindows = true
		writeRawHooks(t, vscodeUserFile, map[string]interface{}{
			"type":    "command",
			"command": "'" + binPath + "' --platform vscode --log '" + logPath + "' pre-tool",
		})
		writeRawHooks(t, copilotUserFile, map[string]interface{}{
			"type":    "command",
			"command": "& '" + binPath + "' --platform copilot --log '" + logPath + "' pre-tool",
		})
		t.Setenv("VSCODE_PID", "9999")
		runPreToolWithInput(t, "copilot", makePreToolPayload(t, "win-stale-vs", ""))
		if got := readEventHarnesses(t, logPath); len(got) != 1 || got[0] != "vscode_copilot" {
			t.Fatalf("recorded harnesses = %v, want single [vscode_copilot]", got)
		}
	})
}

// Which product a hook ran for, and that both of Beacon's files record one event for it. The
// environments and programs are those measured on Copilot CLI 1.0.10, 1.0.60 and 1.0.129 and on VS
// Code 1.151's Agent Host.
func TestCopilotCompatNamesTheRuntimeThatRanTheHook(t *testing.T) {
	const (
		cliProgram  = "/usr/lib/node_modules/@github/copilot-linux-x64/copilot"
		hostProgram = "/home/a/.vscode-server/cli/servers/Stable-1/server/node_modules/@microsoft/copilot-sdk-linux-x64/prebuilds/linux-x64/copilot-runtime"
		agentHost   = "github_copilot_vscode_agent"
		hookDir     = "/home/a/.copilot/hooks"
	)
	for _, tc := range []struct {
		name    string
		env     map[string]string
		program string
		args    []string
		want    string
	}{
		{"a release that names only itself", map[string]string{"COPILOT_CLI": "1"}, cliProgram, nil, "copilot_cli"},
		{"an older release run by Node", map[string]string{"COPILOT_CLI": "1"}, "/usr/bin/node", []string{"node", "/usr/lib/node_modules/@github/copilot/index.js"}, "copilot_cli"},
		{"a Windows release", map[string]string{"COPILOT_CLI": "1"}, `C:\npm\@github\copilot-win32-x64\copilot.exe`, nil, "copilot_cli"},
		{"a current release", map[string]string{"COPILOT_CLI": "1", "COPILOT_HOOK_DIR": hookDir}, cliProgram, nil, "copilot_cli"},
		{"a release started from a VS Code terminal of an agent", map[string]string{"COPILOT_CLI": "1", "COPILOT_HOOK_DIR": hookDir, "AI_AGENT": agentHost}, cliProgram, nil, "copilot_cli"},
		{"VS Code's Agent Host", map[string]string{"COPILOT_CLI": "1", "COPILOT_HOOK_DIR": hookDir, "AI_AGENT": agentHost}, hostProgram, nil, "vscode_copilot"},
		{"VS Code's Agent Host, program unknown", map[string]string{"COPILOT_CLI": "1", "COPILOT_HOOK_DIR": hookDir, "AI_AGENT": agentHost}, "", nil, "vscode_copilot"},
		{"another program on the Copilot SDK", map[string]string{"COPILOT_CLI": "1", "COPILOT_HOOK_DIR": hookDir}, hostProgram, nil, "copilot_cli"},
		{"VS Code's own hook runner, opened from Copilot CLI", map[string]string{"COPILOT_CLI": "1", "VSCODE_PID": "7"}, "/usr/share/code/code", nil, "vscode_copilot"},
	} {
		for _, first := range []string{"vscode", "copilot"} {
			t.Run(tc.name+", "+first+" first", func(t *testing.T) {
				logPath, binPath, copilotFile, vscodeFile := setupCopilotCompatTest(t)
				writeCopilotStyleHooksFile(t, copilotFile, binPath, logPath, "copilot")
				writeCopilotStyleHooksFile(t, vscodeFile, binPath, logPath, "vscode")
				for key, value := range tc.env {
					t.Setenv(key, value)
				}
				hookRunner = func() (string, []string) { return tc.program, tc.args }
				second := map[string]string{"vscode": "copilot", "copilot": "vscode"}[first]
				for _, platform := range []string{first, second} {
					runPreToolWithInput(t, platform, `{"hook_event_name":"PreToolUse","session_id":"s1","tool_name":"Bash","tool_input":{"command":"echo hi"}}`)
				}
				if got := readEventHarnesses(t, logPath); len(got) != 1 || got[0] != tc.want {
					t.Fatalf("recorded harnesses = %v, want one %s", got, tc.want)
				}
			})
		}
	}
}

// Beacon's administrator-managed hooks record in VS Code's Agent Host as they do in Copilot CLI: no
// file a person can write silences them.
func TestManagedCopilotHookNeverStandsDownInVSCodeAgentHost(t *testing.T) {
	logPath, binPath, copilotFile, vscodeFile := setupCopilotCompatTest(t)
	writeCopilotStyleHooksFile(t, copilotFile, binPath, logPath, "copilot")
	writeCopilotStyleHooksFile(t, vscodeFile, binPath, logPath, "vscode")
	t.Setenv("COPILOT_CLI", "1")
	t.Setenv("COPILOT_HOOK_DIR", "/etc/github-copilot/policy.d")
	t.Setenv("AI_AGENT", "github_copilot_vscode_agent")
	managedFlag = true
	t.Cleanup(func() { managedFlag = false })
	runPreToolWithInput(t, "copilot", `{"hook_event_name":"PreToolUse","session_id":"s1","tool_name":"Bash","tool_input":{"command":"echo hi"}}`)
	if got := readEventHarnesses(t, logPath); len(got) != 1 || got[0] != "vscode_copilot" {
		t.Fatalf("recorded harnesses = %v, want [vscode_copilot]", got)
	}
}
