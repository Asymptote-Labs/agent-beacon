package hooks

import (
	"regexp"
	"runtime"
	"strings"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/hookcmd"
)

// claudeHooksOnWindows is whether Claude Code hook commands are written for Windows. Tests set it
// to exercise the Windows form on every platform.
var claudeHooksOnWindows = runtime.GOOS == "windows"

// claudeBarePath matches a Windows path that Git Bash and PowerShell both read as one plain word
// when it is unquoted and written with forward slashes.
var claudeBarePath = regexp.MustCompile(`^[A-Za-z]:[\\/][\p{L}\p{N}._~\\/-]+$`)

// claudeShellExit passes the hook's exit code on. PowerShell reports a native program's failure as
// exit code 1 whatever the program returned. In bash the variable is unset, and a bare `exit`
// returns the last command's status, so the tail means the same there. hookcmd.Fields stops at the
// `;`, so the subcommand is still the command's last field.
const claudeShellExit = "; exit $LASTEXITCODE"

// claudeHookShell is how the commands of Beacon's Claude Code hooks are written: prefix, the
// subcommand, then suffix, with shell as the entry's `shell` field.
type claudeHookShell struct {
	prefix, suffix, shell string
}

// claudeHookShellFor picks the form for the shell Claude Code runs hooks with: sh on macOS and
// Linux, and on Windows Git Bash, or PowerShell when Git Bash is not installed. The installer
// cannot know which of those two it will be (Git can be installed or removed later, and a system
// install writes one file for every account), so the Windows command has to run in both.
//
// The quoted path that bash runs is a string expression to PowerShell, which refuses the flags
// after it, and PowerShell's call operator `&` is a syntax error in bash. An unquoted path with
// forward slashes is a program to both. A path that needs quoting (a profile directory with a
// space) has no form both accept, so that command is written for PowerShell, which every Windows
// has, and names it in `shell`.
func claudeHookShellFor(binaryPath, logPath, configPath string) claudeHookShell {
	if !claudeHooksOnWindows {
		return claudeHookShell{prefix: endpointCommandPrefix("claude", binaryPath, logPath, configPath)}
	}
	// The shells escape a single quote inside single quotes differently.
	if claudeBarePath.MatchString(binaryPath) && !strings.Contains(logPath+configPath, "'") {
		quoted := endpointCommandPrefix("claude", binaryPath, logPath, configPath)
		bare := strings.ReplaceAll(binaryPath, `\`, "/")
		return claudeHookShell{
			prefix: bare + strings.TrimPrefix(quoted, hookCommandQuote(binaryPath)),
			suffix: claudeShellExit,
		}
	}
	return claudeHookShell{
		prefix: powershellCommandPrefix("claude", binaryPath, logPath, configPath),
		suffix: claudeShellExit,
		shell:  "powershell",
	}
}

// finish completes every command in groups, which so far end with their subcommand.
func (s claudeHookShell) finish(groups map[string][]settingsHookGroup) {
	for _, eventGroups := range groups {
		for _, group := range eventGroups {
			for i := range group.Hooks {
				group.Hooks[i].Command += s.suffix
				group.Hooks[i].Shell = s.shell
			}
		}
	}
}

// claudeShellNeedsReinstall reports whether a settings file on Windows holds a Beacon hook written
// by a version that quoted the program for bash alone, which fails on every event where Claude
// Code runs hooks through PowerShell.
func claudeShellNeedsReinstall(path string) bool {
	if !claudeHooksOnWindows {
		return false
	}
	settings, err := readSettingsHooks(path)
	if err != nil {
		return false
	}
	for _, groups := range settings.hooks {
		for _, group := range groups {
			for _, hook := range group.Hooks {
				if strings.HasPrefix(strings.TrimSpace(hook.Command), "'") && hookcmd.IsEndpointHook(hook.Command, "claude") {
					return true
				}
			}
		}
	}
	return false
}
