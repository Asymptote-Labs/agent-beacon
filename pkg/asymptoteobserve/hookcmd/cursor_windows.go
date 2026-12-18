package hookcmd

import (
	"path/filepath"

	"golang.org/x/sys/windows"
)

// CursorManagedHooksPath is Cursor's (and Grok Build desktop's) enterprise hooks file on Windows:
// %ProgramData%\Cursor\hooks.json. Resolved through FOLDERID_ProgramData (never the user-controlled
// ProgramData environment variable), matching Cursor's own loader.
func CursorManagedHooksPath() string {
	programData, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil || programData == "" {
		programData = `C:\ProgramData`
	}
	return filepath.Join(programData, "Cursor", "hooks.json")
}
