package hooks

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/hookcmd"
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
		// Copilot CLI refuses a hook that names neither bash nor powershell.
		shell := refs[0].Bash
		if copilotHooksRunInPowerShell {
			shell = refs[0].PowerShell
		}
		if shell != refs[0].Command {
			t.Fatalf("hooks[%s] = %+v, want the command in the field for Copilot's shell too", ev, refs)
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

func TestCopilotHooksOnWindowsRunThroughPowerShell(t *testing.T) {
	prev := copilotHooksRunInPowerShell
	copilotHooksRunInPowerShell = true
	t.Cleanup(func() { copilotHooksRunInPowerShell = prev })

	path := filepath.Join(t.TempDir(), "beacon-copilot.json")
	binary := `C:\ProgramData\Beacon\Endpoint\hooks\beacon-hooks.exe`
	logPath := `C:\Users\O'Brien\.beacon\endpoint\logs\runtime.jsonl`
	configPath := `C:\ProgramData\Beacon\Endpoint\config.json`

	// Seed an unrelated user hook using the powershell/bash fields to verify roundtrip preservation.
	existing := `{"version":1,"hooks":{"PreToolUse":[{"type":"command","bash":"echo keep","powershell":"Write-Output keep"}]}}`
	if err := os.WriteFile(path, []byte(existing), 0600); err != nil {
		t.Fatal(err)
	}

	if err := installCopilotHooks(path, binary, logPath, configPath); err != nil {
		t.Fatalf("installCopilotHooks: %v", err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	managed, err := ConfigHasEndpointHook(data, "copilot")
	if err != nil || !managed {
		t.Fatalf("ConfigHasEndpointHook = (%v, %v), want (true, nil)", managed, err)
	}
	if !isCopilotInstalledAt(path) {
		t.Fatalf("isCopilotInstalledAt(%s) = false, want true", path)
	}

	var doc copilotHooksFile
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("unmarshal %s: %v", path, err)
	}

	wantSubcommands := map[string]string{
		"SessionStart":       "session-start",
		"SessionEnd":         "session-end",
		"UserPromptSubmit":   "prompt-submit",
		"PreToolUse":         "pre-tool",
		"PostToolUse":        "post-tool",
		"PostToolUseFailure": "post-tool",
		"SubagentStart":      "subagent-start",
		"SubagentStop":       "subagent-stop",
		"Stop":               "stop",
	}
	for event, subcommand := range wantSubcommands {
		refs := doc.Hooks[event]
		var beaconCmd string
		for _, ref := range refs {
			if hookcmd.IsEndpointHook(ref.Command, "copilot") {
				beaconCmd = ref.Command
				if ref.PowerShell != ref.Command || ref.Bash != "" {
					t.Fatalf("%s hook = %+v, want the command in powershell only", event, ref)
				}
			}
		}
		if beaconCmd == "" {
			t.Fatalf("%s missing Beacon copilot hook: %+v", event, refs)
		}
		if !strings.HasPrefix(beaconCmd, "& '"+binary+"' --platform copilot ") {
			t.Fatalf("%s command = %q, want PowerShell call operator prefix", event, beaconCmd)
		}
		if !hookcmd.Runs(beaconCmd, "copilot", subcommand) {
			t.Fatalf("hookcmd.Runs(%q, copilot, %s) = false", beaconCmd, subcommand)
		}
		if got := hookcmd.Executable(beaconCmd); got != binary {
			t.Fatalf("Executable(%q) = %q, want %q", beaconCmd, got, binary)
		}
		if got := hookcmd.FlagValue(beaconCmd, "--log"); got != logPath {
			t.Fatalf("--log = %q, want %q (single quote doubled in PowerShell string)", got, logPath)
		}
	}

	changed, err := removeCopilotEndpointHooks(path)
	if err != nil || !changed {
		t.Fatalf("removeCopilotEndpointHooks = (%v, %v), want (true, nil)", changed, err)
	}
	if isCopilotInstalledAt(path) {
		t.Fatal("isCopilotInstalledAt = true after uninstall")
	}
	remaining, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read remaining %s: %v", path, err)
	}
	if !strings.Contains(string(remaining), "Write-Output keep") || !strings.Contains(string(remaining), "echo keep") {
		t.Fatalf("uninstall dropped non-Beacon bash/powershell hook fields:\n%s", remaining)
	}
}
