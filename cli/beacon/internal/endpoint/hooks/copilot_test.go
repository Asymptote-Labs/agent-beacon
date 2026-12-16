package hooks

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
)

func TestCopilotHooksInstallStatusUninstall(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	t.Setenv("COPILOT_HOME", "")

	logPath := filepath.Join(home, ".beacon", "endpoint", "logs", "runtime.jsonl")
	opts := CopilotOptions{Level: LevelUser, LogPath: logPath, UserMode: true}

	if status := CopilotHookStatus(opts); status.Installed {
		t.Fatalf("CopilotHookStatus before install = %+v, want not installed", status)
	}

	status, err := InstallCopilot(opts)
	if err != nil {
		t.Fatalf("InstallCopilot: %v", err)
	}
	wantPath := filepath.Join(home, ".copilot", "hooks", "beacon-copilot.json")
	if !status.Installed || status.HooksPath != wantPath {
		t.Fatalf("InstallCopilot status = %+v, want installed at %s", status, wantPath)
	}

	data, err := os.ReadFile(wantPath)
	if err != nil {
		t.Fatalf("read %s: %v", wantPath, err)
	}
	var doc copilotHooksFile
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("unmarshal %s: %v", wantPath, err)
	}
	if doc.Version != 1 {
		t.Fatalf("version = %d, want 1", doc.Version)
	}
	for _, ev := range []string{"SessionStart", "SessionEnd", "UserPromptSubmit", "PreToolUse", "PostToolUse", "PostToolUseFailure", "SubagentStart", "SubagentStop", "Stop"} {
		refs := doc.Hooks[ev]
		if len(refs) != 1 || !strings.Contains(refs[0].Command, "--platform copilot") {
			t.Fatalf("hooks[%s] = %+v, want single copilot hook", ev, refs)
		}
	}

	if got := CopilotHookStatus(opts); !got.Installed {
		t.Fatalf("CopilotHookStatus after install = %+v, want installed", got)
	}

	// Preserve unrelated user hooks in the same file on reinstall and uninstall.
	doc.Hooks["PreToolUse"] = append(doc.Hooks["PreToolUse"], copilotHookRef{Type: "command", Command: "/usr/local/bin/custom-guard"})
	updated, _ := json.MarshalIndent(doc, "", "  ")
	if err := os.WriteFile(wantPath, updated, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := UninstallCopilot(opts); err != nil {
		t.Fatalf("UninstallCopilot: %v", err)
	}
	if got := CopilotHookStatus(opts); got.Installed {
		t.Fatalf("CopilotHookStatus after uninstall = %+v, want not installed", got)
	}
	remaining, err := os.ReadFile(wantPath)
	if err != nil {
		t.Fatalf("read remaining %s: %v", wantPath, err)
	}
	if !strings.Contains(string(remaining), "/usr/local/bin/custom-guard") {
		t.Fatalf("uninstall removed user hook: %s", remaining)
	}
}

func TestCopilotHooksRespectsCopilotHome(t *testing.T) {
	home := t.TempDir()
	custom := filepath.Join(t.TempDir(), "custom-copilot")
	testenv.SetHome(t, home)
	t.Setenv("COPILOT_HOME", custom)

	got, err := copilotHooksPath(LevelUser)
	if err != nil {
		t.Fatalf("copilotHooksPath: %v", err)
	}
	want := filepath.Join(custom, "hooks", "beacon-copilot.json")
	if got != want {
		t.Fatalf("copilotHooksPath(user) = %q, want %q", got, want)
	}
}
