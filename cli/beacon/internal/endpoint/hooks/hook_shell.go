package hooks

import (
	"encoding/json"
	"regexp"
	"runtime"
	"slices"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/userfile"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/hookcmd"
)

// Each runtime runs its hook commands with a shell of its choosing, and on Windows they choose
// differently, so a command is written for the shell its own runtime uses:
//
//	cmd.exe     cmdExeCommandPrefix   Factory (documented), Kiro and OpenHands (their code spawns
//	                                  the command with shell: true, which is %ComSpec% there)
//	PowerShell  powershellHookShell   VS Code and DeepSeek Harness (their code), Qwen Code (the
//	                                  entry's `shell` field asks for it)
//	unknown     anyWindowsHookShell   Devin CLI and Devin Desktop
//	either      claudeHookShellFor    Claude Code: Git Bash, or PowerShell without it (documented)
//
// Runtimes that keep endpointCommandPrefix's single quotes on Windows read them there: goose runs
// `sh -c`, Crush its own POSIX shell, Hermes shlex.split with no shell, and Cursor and Grok Build
// put PowerShell's call operator in front of a quoted program themselves.

// hooksOnWindows is whether those commands are written for Windows. Tests set it to exercise the
// Windows form on every platform.
var hooksOnWindows = runtime.GOOS == "windows"

// hookShell is how a runtime's hook commands are written: prefix, the subcommand, then suffix,
// with shell as the entry's `shell` field where the runtime has one.
type hookShell struct {
	prefix, suffix, shell string
}

// command is the whole command for one subcommand.
func (s hookShell) command(subcommand string) string {
	return s.prefix + " " + subcommand + s.suffix
}

// finish completes every command in groups, which so far end with their subcommand.
func (s hookShell) finish(groups map[string][]settingsHookGroup) {
	for _, eventGroups := range groups {
		for _, group := range eventGroups {
			for i := range group.Hooks {
				group.Hooks[i].Command += s.suffix
				group.Hooks[i].Shell = s.shell
			}
		}
	}
}

// powershellExit passes the hook's exit code on. PowerShell reports a native program's failure as
// exit code 1 whatever the program returned. In bash the variable is unset, and a bare `exit`
// returns the last command's status, so the tail means the same there. hookcmd.Fields stops at the
// `;`, so the subcommand is still the command's last field.
const powershellExit = "; exit $LASTEXITCODE"

// powershellHookShell writes for PowerShell on Windows and a POSIX shell elsewhere. The caller sets
// shell when its runtime needs to be told.
func powershellHookShell(platform, binaryPath, logPath, configPath string) hookShell {
	if !hooksOnWindows {
		return hookShell{prefix: endpointCommandPrefix(platform, binaryPath, logPath, configPath)}
	}
	return hookShell{
		prefix: powershellCommandPrefix(platform, binaryPath, logPath, configPath),
		suffix: powershellExit,
	}
}

// barePath matches a Windows path that Git Bash, PowerShell and cmd.exe all read as one plain word
// when it is unquoted and written with forward slashes.
var barePath = regexp.MustCompile(`^[A-Za-z]:[\\/][\p{L}\p{N}._~\\/-]+$`)

// anyWindowsHookShell writes for a runtime whose Windows shell is not known. When no path needs
// quoting, one command runs in Git Bash, PowerShell and cmd.exe alike: unquoted, with forward
// slashes, and without powershellExit, which cmd.exe would hand to the hook as arguments.
// Otherwise there is no such command, and it is written for PowerShell and says so in shell.
func anyWindowsHookShell(platform, binaryPath, logPath, configPath string) hookShell {
	if !hooksOnWindows {
		return hookShell{prefix: endpointCommandPrefix(platform, binaryPath, logPath, configPath)}
	}
	for _, path := range []string{binaryPath, logPath, configPath} {
		if path != "" && !barePath.MatchString(path) {
			quoted := powershellHookShell(platform, binaryPath, logPath, configPath)
			quoted.shell = "powershell"
			return quoted
		}
	}
	slashed := func(path string) string { return strings.ReplaceAll(path, `\`, "/") }
	return hookShell{prefix: strings.Join(endpointCommandArgs(platform, slashed(binaryPath), slashed(logPath), slashed(configPath)), " ")}
}

// quotedForBash reports whether a JSON hooks file on Windows holds a Beacon hook for platform that
// an older version quoted for bash alone, which the runtimes above cannot run (Claude Code, when Git Bash is
// not installed). An entry that also
// carries a `powershell` command is run by that one.
func quotedForBash(path, platform string) bool {
	if !hooksOnWindows {
		return false
	}
	data, err := userfile.ReadFileLimit(path, maxHookConfigBytes)
	if err != nil {
		return false
	}
	var config any
	if json.Unmarshal(data, &config) != nil {
		return false
	}
	return hasBashQuotedHook(config, platform)
}

func hasBashQuotedHook(value any, platform string) bool {
	switch value := value.(type) {
	case []any:
		for _, item := range value {
			if hasBashQuotedHook(item, platform) {
				return true
			}
		}
	case map[string]any:
		command, _ := value["command"].(string)
		powershell, _ := value["powershell"].(string)
		if powershell == "" && strings.HasPrefix(command, "'") &&
			hookcmd.HasPlatform(command, platform) && hookcmd.IsEndpointHook(command, platform) {
			return true
		}
		for _, item := range value {
			if hasBashQuotedHook(item, platform) {
				return true
			}
		}
	}
	return false
}

// checksWindowsShell makes a target's status report hooks quotedForBash finds as needing a
// reinstall, so status names them and the scheduled refresh rewrites them.
// legacy are platforms older versions wrote the target's hooks for, besides its name.
func checksWindowsShell(t Target, legacy ...string) Target {
	check := func(out TargetStatus) TargetStatus {
		stale := func(platform string) bool { return quotedForBash(out.Path, platform) }
		if out.Installed && (stale(t.Name) || slices.ContainsFunc(legacy, stale)) {
			out.NeedsReinstall = true
			out.Message = "Beacon's " + t.Label + " are quoted for a shell this runtime does not use on Windows; rerun beacon endpoint hooks install --harness " + t.Name + " to rewrite them"
		}
		return out
	}
	status := t.Status
	t.Status = func(opts RuntimeOptions) TargetStatus { return check(status(opts)) }
	return t
}
