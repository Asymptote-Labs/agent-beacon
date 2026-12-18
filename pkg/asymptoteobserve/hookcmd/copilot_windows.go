package hookcmd

import (
	"path/filepath"

	"golang.org/x/sys/windows"
)

// CopilotManagedHooksPath is Beacon's policy hooks drop-in for GitHub Copilot CLI on Windows:
// %ProgramData%\GitHub\Copilot\policy.d\beacon-copilot.json. Copilot CLI loads policy hooks before
// user, project and plugin hooks for every account and ignores disableAllHooks and disabledHooks
// for them.
//
// %ProgramData% is resolved through the Windows known folder, never the ProgramData environment
// variable, because a hook inherits the user's environment and a forged ProgramData must never be
// mistaken for the machine's policy directory. The fallback, C:\ProgramData, matches Copilot CLI.
func CopilotManagedHooksPath() string {
	programData, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil || programData == "" {
		programData = `C:\ProgramData`
	}
	return filepath.Join(programData, "GitHub", "Copilot", "policy.d", "beacon-copilot.json")
}
