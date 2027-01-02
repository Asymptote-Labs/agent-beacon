package hooks

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/claudesession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/userfile"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/hookcmd"
)

// ClaudePreToolUseMatcher includes PowerShell because Claude Code uses its native PowerShell tool
// instead of Bash by default on Windows, and Skill so a skill load is recorded with the skill it
// loads (asymptoteobserve.SkillName) before it runs. Sharing it keeps endpoint and web hook setup
// in step.
const ClaudePreToolUseMatcher = "Bash|PowerShell|Edit|Write|MultiEdit|Read|Glob|Grep|WebFetch|WebSearch|Agent|Skill|mcp__.*"

type ClaudeOptions struct {
	Level    Level
	LogPath  string
	UserMode bool
}

type ClaudeStatus struct {
	Installed bool `json:"installed"`
	// NeedsReinstall reports that Beacon's hooks are not what it writes now: an older pre-tool
	// matcher, a Windows command PowerShell cannot run, or another binary or config than the
	// managed drop-in's. Installed stays true so repair still rewrites them.
	NeedsReinstall bool   `json:"needs_reinstall,omitempty"`
	BinaryPath     string `json:"binary_path,omitempty"`
	SettingsPath   string `json:"settings_path,omitempty"`
	Message        string `json:"message,omitempty"`
}

var claudeRuntime = hookRuntime{
	displayName: asymptoteobserve.HarnessDisplayName(asymptoteobserve.HarnessClaudeCode),
	configPath:  claudeSettingsPath,
	install:     installClaudeSettings,
	uninstall:   removeClaudeEndpointHooks,
	isInstalled: isClaudeInstalledAt,
}

func InstallClaude(opts ClaudeOptions) (ClaudeStatus, error) {
	if opts.Level == "" || opts.Level == LevelUser {
		logPath := opts.LogPath
		if logPath == "" {
			logPath = defaultLogPath(opts.UserMode)
		}
		if binaryPath, hookConfigPath, ok := activeClaudeManagedDropIn(logPath); ok {
			settingsPath, err := claudeSettingsPath(opts.Level)
			if err != nil {
				return ClaudeStatus{}, err
			}
			if err := userfile.MkdirAll(filepath.Dir(settingsPath), 0755); err != nil {
				return ClaudeStatus{}, err
			}
			if err := installClaudeSettings(settingsPath, binaryPath, logPath, hookConfigPath); err != nil {
				return ClaudeStatus{}, err
			}
			return ClaudeStatus{
				Installed:    true,
				BinaryPath:   binaryPath,
				SettingsPath: settingsPath,
				Message:      fmt.Sprintf("%s endpoint hooks installed", claudeRuntime.displayName),
			}, nil
		}
	}
	status, err := installRuntimeHooks(claudeRuntime, RuntimeOptions(opts))
	if err != nil {
		return ClaudeStatus{}, err
	}
	return claudeStatusFromRuntime(status), nil
}

func UninstallClaude(opts ClaudeOptions) (ClaudeStatus, error) {
	status, err := uninstallRuntimeHooks(claudeRuntime, RuntimeOptions(opts))
	if err != nil {
		return ClaudeStatus{}, err
	}
	return claudeStatusFromRuntime(status), nil
}

func ClaudeHookStatus(opts ClaudeOptions) ClaudeStatus {
	status := claudeStatusFromRuntime(runtimeHookStatus(claudeRuntime, RuntimeOptions(opts)))
	if status.Installed && claudePreToolMatcherNeedsReinstall(status.SettingsPath) {
		status.NeedsReinstall = true
		status.Message = ClaudeOutdatedHooksMessage(opts.Level)
		return status
	}
	if status.Installed && quotedForBash(status.SettingsPath, "claude") {
		status.NeedsReinstall = true
		status.Message = "Beacon's Claude Code hooks fail where Claude Code runs hooks through PowerShell (no Git Bash); rerun " + claudeReinstallCommand(opts.Level) + " to rewrite them"
		return status
	}
	if status.Installed && (opts.Level == "" || opts.Level == LevelUser) {
		logPath := opts.LogPath
		if logPath == "" {
			logPath = defaultLogPath(opts.UserMode)
		}
		if claudeManagedAlignmentNeedsReinstall(status.SettingsPath, logPath) {
			status.NeedsReinstall = true
			status.Message = "Beacon's Claude Code hooks use a different binary or config than the managed drop-in; rerun beacon endpoint hooks install --harness claude to align them"
		}
	}
	return status
}

// ClaudeOutdatedHooksMessage explains an installed Beacon pre-tool hook whose matcher is older
// than the one Beacon currently writes and names the command that rewrites it at level.
func ClaudeOutdatedHooksMessage(level Level) string {
	return "Beacon's Claude Code pre-tool hook uses an older matcher; rerun " + claudeReinstallCommand(level) + " to rewrite it"
}

func claudeReinstallCommand(level Level) string {
	command := "beacon endpoint hooks install --harness claude"
	if level == LevelProject {
		command += " --level project"
	}
	return command
}

func claudePreToolMatcherNeedsReinstall(path string) bool {
	settings, err := readSettingsHooks(path)
	if err != nil {
		return false
	}
	for _, group := range settings.hooks["PreToolUse"] {
		for _, hook := range group.Hooks {
			if isSettingsEndpointHookCommand(hook.Command, "claude") && hookcmd.Runs(hook.Command, "claude", "pre-tool") && group.Matcher != ClaudePreToolUseMatcher {
				return true
			}
		}
	}
	return false
}

func IsClaudeInstalled(opts ClaudeOptions) bool {
	return isRuntimeInstalled(claudeRuntime, RuntimeOptions(opts))
}

func claudeStatusFromRuntime(status runtimeStatus) ClaudeStatus {
	return ClaudeStatus{
		Installed:    status.Installed,
		BinaryPath:   status.BinaryPath,
		SettingsPath: status.ConfigPath,
		Message:      status.Message,
	}
}

// Extension points for a build of Beacon that compiles in hook subcommands of its own (see
// version.Edition). Both are nil in this build, which installs exactly the hooks listed in
// installClaudeSettings.
var (
	// claudeExtraHookGroups returns further hook groups to install for Claude Code, keyed by
	// event, given the command prefix Beacon's own hooks use. Their commands carry that prefix,
	// so repair, status and uninstall treat them as Beacon's hooks: a reinstall replaces them and
	// an uninstall removes them. On Windows they are completed like Beacon's own (hookShell).
	claudeExtraHookGroups func(prefix string) map[string][]settingsHookGroup

	// claudeSettingsChanged runs after Beacon has written its hooks into a Claude Code settings
	// file (installed true) or taken them out (installed false). It runs as whoever ran the
	// install, which for a system install's per-user repair is the console user, so files kept
	// next to the settings, such as a command under .claude/commands, stay in step with the hooks.
	claudeSettingsChanged func(settingsPath string, installed bool) error
)

func installClaudeSettings(path, binaryPath, logPath, configPath string) error {
	shell := claudeHookShellFor(binaryPath, logPath, configPath)
	groups := claudeHookGroups(shell)
	if takesPermissionDenied(path) {
		addPermissionDenied(groups, shell)
	}
	if err := installSettingsEndpointHookGroups(path, "claude", groups); err != nil {
		return err
	}
	if claudeSettingsChanged != nil {
		return claudeSettingsChanged(path, true)
	}
	return nil
}

// claudeHookGroups are Beacon's Claude Code hooks, by event, with commands written for shell: what a person's settings file gets, and what Claude Code's managed settings get
// (ClaudeManagedHooks).
func claudeHookGroups(shell hookShell) map[string][]settingsHookGroup {
	prefix := shell.prefix
	endpointHooks := map[string]settingsHookGroup{
		"SessionStart":       {Hooks: []settingsHookRef{{Type: "command", Command: prefix + " session-start"}}},
		"UserPromptSubmit":   {Hooks: []settingsHookRef{{Type: "command", Command: prefix + " prompt-submit", Timeout: 30}}},
		"PreToolUse":         {Matcher: ClaudePreToolUseMatcher, Hooks: []settingsHookRef{{Type: "command", Command: prefix + " pre-tool"}}},
		"PostToolUse":        {Matcher: "*", Hooks: []settingsHookRef{{Type: "command", Command: prefix + " post-tool"}}},
		"PostToolUseFailure": {Matcher: "*", Hooks: []settingsHookRef{{Type: "command", Command: prefix + " post-tool"}}},
		"Stop":               {Hooks: []settingsHookRef{{Type: "command", Command: prefix + " stop", Timeout: 45}}},
		"SubagentStart":      {Hooks: []settingsHookRef{{Type: "command", Command: prefix + " subagent-start"}}},
		"SubagentStop":       {Hooks: []settingsHookRef{{Type: "command", Command: prefix + " subagent-stop"}}},
		"PermissionRequest":  {Matcher: "*", Hooks: []settingsHookRef{{Type: "command", Command: prefix + " permission-request"}}},
		"SessionEnd":         {Hooks: []settingsHookRef{{Type: "command", Command: prefix + " session-end"}}},
	}
	groups := make(map[string][]settingsHookGroup, len(endpointHooks))
	for event, group := range endpointHooks {
		groups[event] = []settingsHookGroup{group}
	}
	if claudeExtraHookGroups != nil {
		for event, extra := range claudeExtraHookGroups(prefix) {
			groups[event] = append(groups[event], extra...)
		}
	}
	shell.finish(groups)
	return groups
}

func removeClaudeEndpointHooks(path string) (bool, error) {
	removed, err := removeSettingsEndpointHooks(path, "claude")
	if err != nil {
		return removed, err
	}
	if claudeSettingsChanged != nil {
		if err := claudeSettingsChanged(path, false); err != nil {
			return removed, err
		}
	}
	return removed, nil
}

func isClaudeInstalledAt(path string) bool {
	return isSettingsEndpointInstalledAt(path, "claude")
}

func claudeSettingsPath(level Level) (string, error) {
	switch level {
	case "", LevelUser:
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		dir, _ := claudesession.InstallConfigDir(home)
		if dir == "" {
			return "", fmt.Errorf("home directory is empty")
		}
		return filepath.Join(dir, "settings.json"), nil
	case LevelProject:
		cwd, err := os.Getwd()
		if err != nil {
			return "", err
		}
		return filepath.Join(cwd, ".claude", "settings.json"), nil
	default:
		return "", fmt.Errorf("unknown hook level %q", level)
	}
}
