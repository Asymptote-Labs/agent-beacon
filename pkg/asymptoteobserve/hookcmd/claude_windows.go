package hookcmd

import (
	"path/filepath"

	"golang.org/x/sys/windows"
)

// ClaudeManagedSettingsDir is the directory of Claude Code's file-based managed settings
// (managed-settings.json and managed-settings.d) on Windows: %ProgramFiles%\ClaudeCode. Claude Code
// no longer reads the legacy C:\ProgramData\ClaudeCode.
//
// %ProgramFiles% is found through the known folder and never through the ProgramFiles variable: a
// hook inherits the environment Claude Code runs in, which the person controls, and a variable
// pointing at a folder of their own would let them pass a forged drop-in off as the managed one.
func ClaudeManagedSettingsDir() string {
	programFiles, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil || programFiles == "" {
		programFiles = `C:\Program Files`
	}
	return filepath.Join(programFiles, "ClaudeCode")
}
