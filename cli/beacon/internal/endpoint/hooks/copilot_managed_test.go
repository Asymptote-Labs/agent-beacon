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

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/hookcmd"
)

func managedCopilotFixture(t *testing.T) (hooksPath, binaryPath string) {
	t.Helper()
	dir := t.TempDir()
	hooksPath = filepath.Join(dir, "policy.d", "beacon-copilot.json")
	binaryPath = filepath.Join(dir, "system", "hooks", "beacon-hooks")
	t.Cleanup(ReplaceCopilotManagedForTests(hooksPath, binaryPath))
	return hooksPath, binaryPath
}

func TestInstallCopilotManagedWritesReadablePolicyDropInAndBinary(t *testing.T) {
	hooksPath, binaryPath := managedCopilotFixture(t)
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")

	status, err := InstallCopilotManaged(logPath)
	if err != nil {
		t.Fatalf("InstallCopilotManaged: %v", err)
	}
	if !status.Installed || !status.Managed || status.HooksPath != hooksPath || status.BinaryPath != binaryPath {
		t.Fatalf("unexpected status: %+v", status)
	}

	if runtime.GOOS != "windows" {
		info, err := os.Stat(hooksPath)
		if err != nil {
			t.Fatal(err)
		}
		if mode := info.Mode().Perm(); mode != 0o644 {
			t.Fatalf("policy drop-in mode = %04o, want 0644", mode)
		}
		binInfo, err := os.Stat(binaryPath)
		if err != nil {
			t.Fatal(err)
		}
		if binInfo.Mode().Perm()&0o111 != 0o111 {
			t.Fatalf("managed hooks binary mode = %04o, want world-executable", binInfo.Mode().Perm())
		}
	}

	// Verify every Copilot event is registered and status/binaries report them.
	if st := CopilotManagedHookStatus(); !st.Installed || !st.Managed {
		t.Fatalf("CopilotManagedHookStatus = %+v, want installed managed", st)
	}
	gotPath, binaries, err := CopilotManagedHookBinaries()
	if err != nil || gotPath != hooksPath || len(binaries) != 1 || binaries[0] != binaryPath {
		t.Fatalf("CopilotManagedHookBinaries = (%q, %v, %v), want (%q, [%q], nil)", gotPath, binaries, err, hooksPath, binaryPath)
	}

	// Verify symlink refusal.
	symlinkPath := filepath.Join(t.TempDir(), "link.json")
	target := filepath.Join(t.TempDir(), "target.json")
	_ = os.WriteFile(target, []byte("{}"), 0o644)
	if err := os.Symlink(target, symlinkPath); err == nil {
		t.Cleanup(ReplaceCopilotManagedForTests(symlinkPath, binaryPath))
		if _, err := InstallCopilotManaged(logPath); err == nil {
			t.Fatal("InstallCopilotManaged wrote through a symlink")
		}
	}
}

func TestUninstallCopilotManagedPreservesAdminEntriesAndRemovesEmptyFile(t *testing.T) {
	hooksPath, _ := managedCopilotFixture(t)
	if err := os.MkdirAll(filepath.Dir(hooksPath), 0o755); err != nil {
		t.Fatal(err)
	}
	adminJSON := `{"version":1,"hooks":{"PreToolUse":[{"type":"command","command":"/opt/corp/audit.sh"}]}}`
	if err := os.WriteFile(hooksPath, []byte(adminJSON), 0o644); err != nil {
		t.Fatal(err)
	}

	if _, err := InstallCopilotManaged(""); err != nil {
		t.Fatal(err)
	}
	if _, err := UninstallCopilotManaged(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(hooksPath)
	if err != nil {
		t.Fatalf("admin entry file removed: %v", err)
	}
	if !strings.Contains(string(data), "/opt/corp/audit.sh") {
		t.Fatalf("admin hook lost on uninstall: %s", data)
	}
	if strings.Contains(string(data), "beacon-hooks") {
		t.Fatalf("Beacon hook left behind after uninstall: %s", data)
	}

	// Now with no admin entries, uninstall deletes the file cleanly.
	_ = os.Remove(hooksPath)
	if _, err := InstallCopilotManaged(""); err != nil {
		t.Fatal(err)
	}
	st, err := UninstallCopilotManaged()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(st.Message, "removed") {
		t.Fatalf("message = %q, want removed", st.Message)
	}
	if _, err := os.Stat(hooksPath); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("empty drop-in was not removed: %v", err)
	}
}

func TestUserInstallCopilotRemovesUserCopyUnderManagedAndKeepsUserModeSeparate(t *testing.T) {
	_, _ = managedCopilotFixture(t)
	systemLog := filepath.Join(t.TempDir(), "system", "runtime.jsonl")
	userLog := filepath.Join(t.TempDir(), "user", "runtime.jsonl")
	homeDir := t.TempDir()
	copilotHome := filepath.Join(homeDir, ".copilot")
	t.Setenv("HOME", homeDir)
	t.Setenv("USERPROFILE", homeDir)
	t.Setenv("COPILOT_HOME", copilotHome)

	// Install a user-level copy pointing at the system log first (without vscode beacon.json).
	userHooksPath := filepath.Join(copilotHome, "hooks", "beacon-copilot.json")
	if _, err := InstallCopilot(CopilotOptions{Level: LevelUser, LogPath: systemLog, UserMode: true}); err != nil {
		t.Fatal(err)
	}
	if !CopilotUserHooksWriteTo(userHooksPath, systemLog) {
		t.Fatal("CopilotUserHooksWriteTo = false for installed user hooks")
	}

	// Now install managed policy hooks for systemLog.
	if _, err := InstallCopilotManaged(systemLog); err != nil {
		t.Fatal(err)
	}

	// Without a VS Code ~/.copilot/hooks/beacon.json writing to systemLog, InstallCopilot reports
	// managed status but keeps beacon-copilot.json so VS Code Copilot Chat keeps recording.
	st, err := InstallCopilot(CopilotOptions{Level: LevelUser, LogPath: systemLog, UserMode: true})
	if err != nil {
		t.Fatal(err)
	}
	if !st.Managed || !st.Installed {
		t.Fatalf("InstallCopilot under managed = %+v, want Managed=true Installed=true", st)
	}
	if _, err := os.Stat(userHooksPath); err != nil {
		t.Fatalf("beacon-copilot.json was removed without vscode beacon.json covering VS Code: %v", err)
	}

	// Once VS Code ~/.copilot/hooks/beacon.json writes to systemLog, InstallCopilot removes the
	// redundant beacon-copilot.json copy.
	if _, err := InstallVSCode(VSCodeOptions{Level: LevelUser, LogPath: systemLog, UserMode: true}); err != nil {
		t.Fatal(err)
	}
	st, err = InstallCopilot(CopilotOptions{Level: LevelUser, LogPath: systemLog, UserMode: true})
	if err != nil {
		t.Fatal(err)
	}
	if !st.Managed || !st.Installed {
		t.Fatalf("InstallCopilot under managed+vscode = %+v, want Managed=true Installed=true", st)
	}
	if _, err := os.Stat(userHooksPath); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("redundant user copy was not removed once vscode beacon.json covered the log: %v", err)
	}
	if CopilotUserHookInstalled() {
		t.Fatal("CopilotUserHookInstalled() = true after user copy removed; managed policy must not count as a user install")
	}

	// A user-mode endpoint feeding its own log still installs and keeps its own user hooks.
	userSt, err := InstallCopilot(CopilotOptions{Level: LevelUser, LogPath: userLog, UserMode: true})
	if err != nil {
		t.Fatal(err)
	}
	if userSt.Managed {
		t.Fatalf("user-mode endpoint took managed status: %+v", userSt)
	}
	data, err := os.ReadFile(userHooksPath)
	if err != nil {
		t.Fatalf("user-mode hooks not written: %v", err)
	}
	var parsed copilotHooksFile
	if err := json.Unmarshal(data, &parsed); err != nil {
		t.Fatal(err)
	}
	for subcommand, events := range hookcmd.CopilotEvents {
		found := false
		for _, event := range events {
			for _, ref := range parsed.Hooks[event] {
				if hookcmd.Runs(ref.Command, "copilot", subcommand) {
					found = true
				}
			}
		}
		if !found {
			t.Fatalf("user-mode hooks missing subcommand %q", subcommand)
		}
	}
}

// End-to-end test: install the managed Copilot CLI policy.d drop-in, execute the exact hook
// commands written into that drop-in against the real embedded beacon-hooks binary, and verify the
// normalized runtime.jsonl events carry harness.name=copilot_cli.
func TestInstallCopilotManagedE2EExecutesRealHooks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX sh -c execution test")
	}
	hooksPath, _ := managedCopilotFixture(t)
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	cwd := t.TempDir()

	if _, err := InstallCopilotManaged(logPath); err != nil {
		t.Fatalf("InstallCopilotManaged: %v", err)
	}
	data, err := os.ReadFile(hooksPath)
	if err != nil {
		t.Fatal(err)
	}
	var policy copilotHooksFile
	if err := json.Unmarshal(data, &policy); err != nil {
		t.Fatal(err)
	}

	runEvent := func(event string, payload map[string]any) {
		t.Helper()
		refs := policy.Hooks[event]
		if len(refs) == 0 {
			t.Fatalf("policy drop-in missing event %q", event)
		}
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("sh", "-c", refs[0].Command)
		cmd.Stdin = strings.NewReader(string(raw))
		cmd.Env = append(os.Environ(),
			"COPILOT_CLI=1",
			"COPILOT_HOOK_DIR="+filepath.Dir(hooksPath),
			"BEACON_DISABLE_GIT_METADATA=1",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("hook %s (%s) failed: %v\n%s", event, refs[0].Command, err, out)
		}
	}

	runEvent("SessionStart", map[string]any{
		"hook_event_name": "SessionStart",
		"session_id":      "copilot-e2e-1",
		"cwd":             cwd,
	})
	runEvent("UserPromptSubmit", map[string]any{
		"hook_event_name": "UserPromptSubmit",
		"session_id":      "copilot-e2e-1",
		"prompt":          "hello from managed copilot policy hook",
		"cwd":             cwd,
	})
	runEvent("PreToolUse", map[string]any{
		"hook_event_name": "PreToolUse",
		"session_id":      "copilot-e2e-1",
		"tool_name":       "bash",
		"tool_input":      map[string]any{"command": "echo e2e-ok"},
		"cwd":             cwd,
	})
	runEvent("SessionEnd", map[string]any{
		"hook_event_name": "SessionEnd",
		"session_id":      "copilot-e2e-1",
		"cwd":             cwd,
	})

	logBytes, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read runtime log: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(logBytes)), "\n")
	if len(lines) < 4 {
		t.Fatalf("expected >=4 events in %s, got %d:\n%s", logPath, len(lines), logBytes)
	}
	seenActions := map[string]bool{}
	for _, line := range lines {
		var ev map[string]any
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("invalid jsonl line %q: %v", line, err)
		}
		eventObj, _ := ev["event"].(map[string]any)
		if action, _ := eventObj["action"].(string); action != "" {
			seenActions[action] = true
		}
		harnessObj, _ := ev["harness"].(map[string]any)
		if name, _ := harnessObj["name"].(string); name != "copilot_cli" {
			t.Fatalf("event harness.name = %q, want copilot_cli (event=%s)", name, line)
		}
	}
	for _, want := range []string{"session.started", "prompt.submitted", "tool.invoked", "session.ended"} {
		if !seenActions[want] {
			t.Fatalf("missing action %q in %v (log:\n%s)", want, seenActions, logBytes)
		}
	}
}
