package hookcmd

import (
	"os"
	"path/filepath"
)

// CodexManagedHooksPath is the hooks file of Codex's system configuration layer on Windows: the
// hooks.json in the folder of %ProgramData%\OpenAI\Codex\config.toml. Codex reads it whether or not
// config.toml exists and treats every hook in it as managed, so it runs without the trust review a
// person's own hooks.json gets, and a person cannot turn it off.
//
// Codex finds %ProgramData% through the known folder, which the ProgramData variable names; it falls
// back to C:\ProgramData, as Codex does.
func CodexManagedHooksPath() string {
	programData := os.Getenv("ProgramData")
	if programData == "" {
		programData = `C:\ProgramData`
	}
	return filepath.Join(programData, "OpenAI", "Codex", "hooks.json")
}
