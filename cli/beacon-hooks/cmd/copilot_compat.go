package cmd

import (
	"encoding/json"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	"github.com/asymptote-labs/agent-beacon/cli/beacon-hooks/internal/agentproc"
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

// hookRunner is the program that ran this hook and its arguments, past any shell. Tests replace it.
var hookRunner = sync.OnceValues(agentproc.Runner)

// copilotProgram says which Copilot program is at executable: GitHub Copilot CLI itself (cli), or
// the Copilot runtime that a program built on the Copilot SDK carries (embedded), as VS Code's Agent
// Host does. An npm install of an older Copilot CLI is a script Node runs.
func copilotProgram(executable string, args []string) (cli, embedded bool) {
	executable = strings.ToLower(strings.ReplaceAll(executable, `\`, "/"))
	switch strings.TrimSuffix(path.Base(executable), ".exe") {
	case "copilot":
		return true, false
	case "copilot-runtime":
		return false, true
	case "node":
		for _, arg := range args[min(1, len(args)):] {
			if resolved, err := filepath.EvalSymlinks(arg); err == nil {
				arg = resolved
			}
			if strings.Contains(strings.ReplaceAll(arg, `\`, "/"), "/@github/copilot/") {
				return true, false
			}
		}
	}
	return false, false
}

// runsUnderCopilotRuntime reports whether the Copilot runtime ran this hook, for GitHub Copilot CLI
// or for a program that embeds it (runsUnderVSCodeAgentHost), rather than VS Code Copilot Chat's own
// hook runner.
//
// All of them load every *.json hook file under ~/.copilot/hooks/. The Copilot runtime exports
// COPILOT_CLI=1 on every hook process it spawns, and since 1.0.100 COPILOT_HOOK_DIR too (measured
// on 1.0.10, 1.0.60, 1.0.100 and 1.0.129). COPILOT_CLI alone is not enough: an editor launched from
// a shell inside Copilot CLI inherits it. An older release is recognized by the program that ran
// the hook.
func runsUnderCopilotRuntime() bool {
	if strings.TrimSpace(os.Getenv("COPILOT_CLI")) != "1" {
		return false
	}
	if strings.TrimSpace(os.Getenv("COPILOT_HOOK_DIR")) != "" {
		return true
	}
	cli, embedded := copilotProgram(hookRunner())
	return cli || embedded
}

// runsUnderVSCodeAgentHost reports whether the Copilot runtime that ran this hook is the one VS
// Code's Agent Host runs its chats on. VS Code starts it without any of its own variables but with
// AI_AGENT naming it, which a Copilot CLI started from one of its terminals inherits, so the
// program decides when it is known.
func runsUnderVSCodeAgentHost() bool {
	if !runsUnderCopilotRuntime() || strings.TrimSpace(os.Getenv("AI_AGENT")) != "github_copilot_vscode_agent" {
		return false
	}
	cli, _ := copilotProgram(hookRunner())
	return !cli
}

// runsUnderCopilotCLI reports whether the current hook invocation was started by GitHub Copilot
// CLI rather than VS Code Copilot.
func runsUnderCopilotCLI() bool {
	return runsUnderCopilotRuntime() && !runsUnderVSCodeAgentHost()
}

// runsUnderVSCodeHook reports whether VS Code ran this hook: its Agent Host, or its own hook runner,
// which leaves VS Code's variables in the environment.
func runsUnderVSCodeHook() bool {
	if runsUnderCopilotRuntime() {
		return runsUnderVSCodeAgentHost()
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
//
// Which copy records depends on the runtime that loads the files, and the name it records under on
// the product (applyPayloadPlatformOverride): in VS Code's Agent Host the Copilot copy records, as
// VS Code Copilot.
func isDuplicateCopilotRun(declaredPlatform, command string, input map[string]interface{}) bool {
	if declaredPlatform != "vscode" && declaredPlatform != "copilot" {
		return false
	}
	event := copilotHookEventFor(command, input)
	if event == "" {
		return false
	}
	if runsUnderCopilotRuntime() {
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

	// VS Code Copilot Chat's own hook runner reads user hooks from ~/.copilot/hooks/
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
