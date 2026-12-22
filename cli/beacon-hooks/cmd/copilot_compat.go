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

// isDuplicateCopilotRun reports whether this hook invocation is a duplicate of Beacon's other
// Copilot/VS Code hook file in the same runtime session.
//
// Both GitHub Copilot CLI and VS Code Copilot load every *.json hook file in ~/.copilot/hooks/
// (and, in trusted workspaces, <project>/.github/hooks/). Only files provably loaded for this
// invocation cause suppression (a duplicate beats a lost event):
//   - When both files are user-level, or both are project-level in the same .github/hooks/ dir,
//     the foreign-platform copy is suppressed.
//   - When one file is user-level and the other is project-level, the user-level file always runs
//     in every session (even in untrusted or subfolder workspaces), while the project-level file
//     runs only in trusted root workspaces. Suppressing the project-level run whenever the other
//     runtime's user-level file provably runs (and records under the active runtime) keeps both
//     trusted workspaces (1 event) and untrusted/subfolder workspaces (1 event, no loss) exact.
func isDuplicateCopilotRun(declaredPlatform, command string, input map[string]interface{}) bool {
	if declaredPlatform != "vscode" && declaredPlatform != "copilot" {
		return false
	}
	event := copilotHookEventFor(command, input)
	if event == "" {
		return false
	}
	if runsUnderCopilotCLI() {
		if isManagedCopilotRun() {
			recordManagedCopilotRun(command, input)
			return false
		}
		if duplicateOfManagedCopilotHook(command, input) {
			return true
		}
		userCopilotPath := copilotUserHooksPath()
		userCopilotRuns := copilotHooksFileRunsHook(userCopilotPath, event, command, "copilot")
		if declaredPlatform == "vscode" {
			if userCopilotRuns {
				return true
			}
			if hookDir := strings.TrimSpace(os.Getenv("COPILOT_HOOK_DIR")); hookDir != "" {
				sibling := filepath.Clean(filepath.Join(hookDir, "beacon-copilot.json"))
				if sibling != filepath.Clean(userCopilotPath) &&
					copilotHooksFileRunsHook(sibling, event, command, "copilot") {
					return true
				}
			}
			return false
		}
		// declaredPlatform == "copilot": suppress a project-level beacon-copilot.json run when
		// user-level beacon.json is provably loaded in Copilot CLI's user hooks directory (and
		// relabelled to copilot_cli) while user-level beacon-copilot.json is absent.
		// Copilot CLI refuses a hook that names no shell, which is how hooks/vscode.go writes them, so
		// only an entry that names one counts: older releases that ran the others record twice, which
		// beats losing the event on newer ones.
		if !userCopilotRuns && userCopilotPath != "" {
			if hookDir := strings.TrimSpace(os.Getenv("COPILOT_HOOK_DIR")); hookDir != "" &&
				filepath.Clean(hookDir) != filepath.Clean(filepath.Dir(userCopilotPath)) {
				userVSCodeSibling := filepath.Join(filepath.Dir(userCopilotPath), "beacon.json")
				if copilotHooksFileHasHook(userVSCodeSibling, event, command, "vscode", true) {
					return true
				}
			}
		}
		return false
	}

	// Non-Copilot-CLI run (VS Code Copilot): VS Code reads user hooks from ~/.copilot/hooks/
	// (the directory containing vscodeUserHooksPath).
	userVSCodePath := vscodeUserHooksPath()
	userVSCodeRuns := copilotHooksFileRunsHook(userVSCodePath, event, command, "vscode")
	userCopilotInVSCodeDir := ""
	if userVSCodePath != "" {
		userCopilotInVSCodeDir = filepath.Join(filepath.Dir(userVSCodePath), "beacon-copilot.json")
	}
	userCopilotRuns := copilotHooksFileRunsHook(userCopilotInVSCodeDir, event, command, "copilot")
	if declaredPlatform == "copilot" {
		if userVSCodeRuns {
			return true
		}
		if userCopilotRuns {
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
	// declaredPlatform == "vscode": suppress a project-level beacon.json run when user-level
	// beacon-copilot.json is provably loaded by VS Code (and relabelled to vscode_copilot via
	// runsUnderVSCodeHook) while user-level beacon.json is absent.
	return runsUnderVSCodeHook() && !userVSCodeRuns && userCopilotRuns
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
// running command under event, started by this very binary. On Windows an entry an older Beacon
// quoted for bash does not count: PowerShell cannot run it, so it must not hide the copy that records.
func copilotHooksFileRunsHook(path, event, command, platform string) bool {
	return copilotHooksFileHasHook(path, event, command, platform, false)
}

// copilotHooksFileHasHook is copilotHooksFileRunsHook, counting with namesShell only entries that
// carry the field for this platform's shell (`powershell` on Windows, `bash` elsewhere).
func copilotHooksFileHasHook(path, event, command, platform string, namesShell bool) bool {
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
		shellCommand := ref.Bash
		if copilotCompatRunsOnWindows {
			shellCommand = ref.PowerShell
		}
		if namesShell && strings.TrimSpace(shellCommand) == "" {
			continue
		}
		cmdText := copilotHookEntryCommand(platform, ref.Command, ref.Bash, ref.PowerShell, ref.Windows)
		if copilotCompatRunsOnWindows && strings.HasPrefix(cmdText, "'") {
			continue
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
