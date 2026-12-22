package hooks

import "strings"

// claudeHookShellFor picks the form for the shell Claude Code runs hooks with: sh on macOS and
// Linux, and on Windows Git Bash, or PowerShell when Git Bash is not installed. The installer
// cannot know which of those two it will be (Git can be installed or removed later, and a system
// install writes one file for every account), so the Windows command has to run in both.
//
// The quoted path that bash runs is a string expression to PowerShell, which refuses the flags
// after it, and PowerShell's call operator `&` is a syntax error in bash. An unquoted path with
// forward slashes is a program to both. A path that needs quoting (a profile directory with a
// space) has no form both accept, so that command is written for PowerShell, which every Windows
// has, and names it in `shell` (which Claude Code reads since 2.1.81).
func claudeHookShellFor(binaryPath, logPath, configPath string) hookShell {
	if !hooksOnWindows {
		return hookShell{prefix: endpointCommandPrefix("claude", binaryPath, logPath, configPath)}
	}
	// The shells escape a single quote inside single quotes differently.
	if barePath.MatchString(binaryPath) && !strings.Contains(logPath+configPath, "'") {
		quoted := endpointCommandPrefix("claude", binaryPath, logPath, configPath)
		bare := strings.ReplaceAll(binaryPath, `\`, "/")
		return hookShell{
			prefix: bare + strings.TrimPrefix(quoted, hookCommandQuote(binaryPath)),
			suffix: powershellExit,
		}
	}
	return hookShell{
		prefix: powershellCommandPrefix("claude", binaryPath, logPath, configPath),
		suffix: powershellExit,
		shell:  "powershell",
	}
}
