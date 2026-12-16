package cmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/hookcmd"
)

// copilotHookEvents maps each Beacon hook subcommand to the event key written into
// ~/.copilot/hooks/beacon-copilot.json and ~/.copilot/hooks/beacon.json.
var copilotHookEvents = map[string]string{
	"session-start":  "SessionStart",
	"session-end":    "SessionEnd",
	"prompt-submit":  "UserPromptSubmit",
	"pre-tool":       "PreToolUse",
	"post-tool":      "PostToolUse",
	"subagent-start": "SubagentStart",
	"subagent-stop":  "SubagentStop",
	"stop":           "Stop",
}

// runsUnderCopilotCLI reports whether the current hook invocation was started by GitHub Copilot
// CLI rather than VS Code Copilot Chat.
//
// Both runtimes load every *.json hook file under ~/.copilot/hooks/. GitHub Copilot CLI always
// exports COPILOT_CLI=1 together with COPILOT_HOOK_DIR on every hook process it spawns (measured
// on Copilot CLI 1.0.128). Requiring COPILOT_HOOK_DIR alongside COPILOT_CLI avoids false positives
// if another editor is launched from a shell inside Copilot CLI, which may inherit COPILOT_CLI
// without COPILOT_HOOK_DIR.
func runsUnderCopilotCLI() bool {
	return strings.TrimSpace(os.Getenv("COPILOT_CLI")) == "1" &&
		strings.TrimSpace(os.Getenv("COPILOT_HOOK_DIR")) != ""
}

// runsUnderVSCodeHook reports whether a non-Copilot-CLI hook invocation carries VS Code's own
// environment variables, indicating VS Code loaded ~/.copilot/hooks/beacon-copilot.json.
func runsUnderVSCodeHook() bool {
	if runsUnderCopilotCLI() {
		return false
	}
	for _, key := range []string{"VSCODE_PID", "VSCODE_CWD", "VSCODE_IPC_HOOK_CLI"} {
		if strings.TrimSpace(os.Getenv(key)) != "" {
			return true
		}
	}
	return false
}

// copilotUserHooksPath is the user hook file Beacon writes for GitHub Copilot CLI:
// $COPILOT_HOME/hooks/beacon-copilot.json (default ~/.copilot/hooks/beacon-copilot.json).
// Tests replace it.
var copilotUserHooksPath = func() string {
	if dir := strings.TrimSpace(os.Getenv("COPILOT_HOME")); dir != "" {
		return filepath.Join(dir, "hooks", "beacon-copilot.json")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".copilot", "hooks", "beacon-copilot.json")
}

// vscodeUserHooksPath is the user hook file Beacon writes for VS Code Copilot:
// ~/.copilot/hooks/beacon.json. Tests replace it.
var vscodeUserHooksPath = func() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".copilot", "hooks", "beacon.json")
}

// copilotRecordsThisHook reports whether Beacon's own Copilot CLI hooks file runs command for
// the event in input, so a run of Beacon's VS Code hook file started by Copilot CLI is a duplicate.
func copilotRecordsThisHook(command string, input map[string]interface{}) bool {
	event := copilotHookEventFor(command, input)
	if event == "" {
		return false
	}
	return copilotHooksFileRunsHook(copilotUserHooksPath(), event, command, "copilot")
}

// vscodeRecordsThisHook reports whether Beacon's own VS Code hooks file runs command for the event
// in input, so a run of Beacon's Copilot CLI hook file started by VS Code is a duplicate.
func vscodeRecordsThisHook(command string, input map[string]interface{}) bool {
	event := copilotHookEventFor(command, input)
	if event == "" {
		return false
	}
	return copilotHooksFileRunsHook(vscodeUserHooksPath(), event, command, "vscode")
}

func copilotHookEventFor(command string, input map[string]interface{}) string {
	if hookEvent := strings.TrimSpace(getFirstStr(input, "hook_event_name", "hookEventName")); hookEvent != "" {
		return hookEvent
	}
	return copilotHookEvents[command]
}

// copilotHooksFileRunsHook reports whether a flat Copilot/VS Code hooks file
// (`{"hooks": {"Event": [{"type": "command", "command": "..."}]}}`) has an entry for platform
// running command under event, started by this very binary.
func copilotHooksFileRunsHook(path, event, command, platform string) bool {
	if path == "" || event == "" || command == "" {
		return false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	var file struct {
		Hooks map[string][]struct {
			Command string `json:"command"`
			Bash    string `json:"bash"`
			Matcher string `json:"matcher"`
		} `json:"hooks"`
	}
	if json.Unmarshal(data, &file) != nil {
		return false
	}
	for _, ref := range file.Hooks[event] {
		if matcher := strings.TrimSpace(ref.Matcher); matcher != "" && matcher != "*" {
			continue
		}
		cmdText := strings.TrimSpace(ref.Command)
		if cmdText == "" {
			cmdText = strings.TrimSpace(ref.Bash)
		}
		if !entryRunsThisBinary(cmdText) {
			continue
		}
		if hookcmd.Runs(cmdText, platform, command) {
			return true
		}
	}
	return false
}
