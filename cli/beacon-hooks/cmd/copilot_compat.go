package cmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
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

// copilotCompatRunsOnWindows reports whether hooks are executed under Windows (PowerShell), where
// "powershell"/"windows" fields take precedence over "command" and Unix-only "bash" is skipped.
// Tests replace it.
var copilotCompatRunsOnWindows = runtime.GOOS == "windows"

// copilotRecordsThisHook reports whether Beacon's own Copilot CLI hooks file provably runs
// command for the event in input, so a run of Beacon's VS Code hook file started by Copilot CLI is
// a duplicate.
//
// Only files Copilot CLI provably loads for this invocation count (a duplicate beats a lost event):
//   - The user hook file ($COPILOT_HOME/hooks/beacon-copilot.json or ~/.copilot/hooks/beacon-copilot.json),
//     which Copilot CLI loads in every session.
//   - The sibling beacon-copilot.json inside COPILOT_HOOK_DIR, which is the exact directory Copilot
//     CLI just loaded this beacon.json from (covering project-scope .github/hooks/ installs without
//     guessing whether an untrusted folder's project hooks would run).
func copilotRecordsThisHook(command string, input map[string]interface{}) bool {
	event := copilotHookEventFor(command, input)
	if event == "" {
		return false
	}
	if copilotHooksFileRunsHook(copilotUserHooksPath(), event, command, "copilot") {
		return true
	}
	if hookDir := strings.TrimSpace(os.Getenv("COPILOT_HOOK_DIR")); hookDir != "" {
		sibling := filepath.Clean(filepath.Join(hookDir, "beacon-copilot.json"))
		if sibling != filepath.Clean(copilotUserHooksPath()) &&
			copilotHooksFileRunsHook(sibling, event, command, "copilot") {
			return true
		}
	}
	return false
}

// vscodeRecordsThisHook reports whether Beacon's own VS Code hooks file provably runs command for
// the event in input, so a run of Beacon's Copilot CLI hook file started by VS Code is a duplicate.
//
// Only files VS Code provably loads for this invocation count (a duplicate beats a lost event):
//   - The user hook file (~/.copilot/hooks/beacon.json), which VS Code loads in every session.
//   - A project-scope <dir>/.github/hooks/beacon.json ONLY when user-level beacon-copilot.json does
//     not run this hook and <dir>/.github/hooks/beacon-copilot.json (for an exact cwd/workspace root
//     in input, never a parent git root or VSCODE_CWD) does — which proves VS Code trusted that
//     workspace and is actively loading .github/hooks/*.json from that exact directory.
func vscodeRecordsThisHook(command string, input map[string]interface{}) bool {
	event := copilotHookEventFor(command, input)
	if event == "" {
		return false
	}
	if copilotHooksFileRunsHook(vscodeUserHooksPath(), event, command, "vscode") {
		return true
	}
	if copilotHooksFileRunsHook(copilotUserHooksPath(), event, command, "copilot") {
		// User-level beacon-copilot.json runs even in untrusted folders or subfolder workspaces
		// where VS Code does not load a project-level .github/hooks/beacon.json, so do not suppress
		// based on an unproven project file.
		return false
	}
	for _, dir := range copilotInputWorkspaceDirs(input) {
		hooksDir := filepath.Join(dir, ".github", "hooks")
		if copilotHooksFileRunsHook(filepath.Join(hooksDir, "beacon-copilot.json"), event, command, "copilot") &&
			copilotHooksFileRunsHook(filepath.Join(hooksDir, "beacon.json"), event, command, "vscode") {
			return true
		}
	}
	return false
}

// copilotInputWorkspaceDirs returns the deduplicated exact workspace/cwd directories explicitly
// reported in the hook payload. It intentionally does not walk parent directories (e.g. git root)
// or fall back to launch-time environment variables like VSCODE_CWD, because VS Code only loads
// .github/hooks/*.json from opened, trusted workspace roots.
func copilotInputWorkspaceDirs(input map[string]interface{}) []string {
	if input == nil {
		return nil
	}
	var dirs []string
	seen := make(map[string]struct{})
	add := func(dir string) {
		dir = strings.TrimSpace(dir)
		if dir == "" {
			return
		}
		dir = filepath.Clean(dir)
		if _, ok := seen[dir]; ok {
			return
		}
		seen[dir] = struct{}{}
		dirs = append(dirs, dir)
	}

	add(getFirstStr(input, "cwd"))
	for _, key := range []string{"workspace_roots", "workspaceFolders"} {
		if roots, ok := input[key].([]interface{}); ok {
			for _, root := range roots {
				if s, ok := root.(string); ok {
					add(s)
				}
			}
		}
	}
	return dirs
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
			Command    string `json:"command"`
			Bash       string `json:"bash"`
			PowerShell string `json:"powershell"`
			Windows    string `json:"windows"`
			Matcher    string `json:"matcher"`
		} `json:"hooks"`
	}
	if json.Unmarshal(data, &file) != nil {
		return false
	}
	for _, ref := range file.Hooks[event] {
		if matcher := strings.TrimSpace(ref.Matcher); matcher != "" && matcher != "*" {
			continue
		}
		cmdText := copilotHookEntryCommand(platform, ref.Command, ref.Bash, ref.PowerShell, ref.Windows)
		if !entryRunsThisBinary(cmdText) {
			continue
		}
		if hookcmd.Runs(cmdText, platform, command) {
			return true
		}
	}
	return false
}

func copilotHookEntryCommand(platform, command, bash, powershell, windows string) string {
	var candidates []string
	if copilotCompatRunsOnWindows {
		if platform == "copilot" {
			candidates = []string{powershell, windows, command}
		} else {
			candidates = []string{windows, powershell, command}
		}
	} else {
		candidates = []string{bash, command}
	}
	for _, candidate := range candidates {
		if trimmed := strings.TrimSpace(candidate); trimmed != "" {
			return trimmed
		}
	}
	return ""
}
