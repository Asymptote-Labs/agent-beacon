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

// copilotRecordsThisHook reports whether Beacon's own Copilot CLI hooks file (user or project)
// runs command for the event in input, so a run of Beacon's VS Code hook file started by Copilot
// CLI is a duplicate.
func copilotRecordsThisHook(command string, input map[string]interface{}) bool {
	event := copilotHookEventFor(command, input)
	if event == "" {
		return false
	}
	for _, path := range copilotHooksPathsFor(input, copilotUserHooksPath(), "beacon-copilot.json", true, "COPILOT_PROJECT_DIR", false) {
		if copilotHooksFileRunsHook(path, event, command, "copilot") {
			return true
		}
	}
	return false
}

// vscodeRecordsThisHook reports whether Beacon's own VS Code hooks file (user or project) runs
// command for the event in input, so a run of Beacon's Copilot CLI hook file started by VS Code is
// a duplicate.
func vscodeRecordsThisHook(command string, input map[string]interface{}) bool {
	event := copilotHookEventFor(command, input)
	if event == "" {
		return false
	}
	for _, path := range copilotHooksPathsFor(input, vscodeUserHooksPath(), "beacon.json", false, "VSCODE_CWD", true) {
		if copilotHooksFileRunsHook(path, event, command, "vscode") {
			return true
		}
	}
	return false
}

// copilotHooksPathsFor returns the deduplicated list of user and project hook files where filename
// can be loaded for this invocation. Both GitHub Copilot CLI and VS Code load user hooks under
// ~/.copilot/hooks/*.json and repository/workspace hooks under <project>/.github/hooks/*.json
// (including the enclosing git repository root when cwd is a subdirectory).
//
// When envFallbackOnly is true, envKey is consulted only when input carries no cwd/workspace root
// (e.g. VSCODE_CWD reflects where VS Code was launched and may differ from the active workspace).
func copilotHooksPathsFor(input map[string]interface{}, userPath, filename string, includeHookDir bool, envKey string, envFallbackOnly bool) []string {
	var paths []string
	seen := make(map[string]struct{})
	add := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" {
			return
		}
		p = filepath.Clean(p)
		if _, ok := seen[p]; ok {
			return
		}
		seen[p] = struct{}{}
		paths = append(paths, p)
	}

	add(userPath)
	if includeHookDir {
		if hookDir := strings.TrimSpace(os.Getenv("COPILOT_HOOK_DIR")); hookDir != "" {
			add(filepath.Join(hookDir, filename))
		}
	}
	for _, dir := range copilotProjectDirs(input, envKey, envFallbackOnly) {
		add(filepath.Join(dir, ".github", "hooks", filename))
		if gitRoot := findGitRoot(dir); gitRoot != "" {
			add(filepath.Join(gitRoot, ".github", "hooks", filename))
		}
	}
	return paths
}

func copilotProjectDirs(input map[string]interface{}, envKey string, envFallbackOnly bool) []string {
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

	if input != nil {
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
	}
	if envKey != "" && (!envFallbackOnly || len(dirs) == 0) {
		add(os.Getenv(envKey))
	}
	return dirs
}

// findGitRoot returns the enclosing git repository root for dir (the nearest ancestor containing
// a .git directory or worktree pointer file), or "" when dir is not inside a git repository.
func findGitRoot(dir string) string {
	cur, err := filepath.Abs(dir)
	if err != nil || cur == "" {
		return ""
	}
	for {
		if _, err := os.Lstat(filepath.Join(cur, ".git")); err == nil {
			return cur
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return ""
		}
		cur = parent
	}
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
