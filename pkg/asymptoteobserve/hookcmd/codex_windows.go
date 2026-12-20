package hookcmd

import (
	"path/filepath"

	"golang.org/x/sys/windows"
)

// CodexManagedHooksPath is the hooks file of Codex's system configuration layer on Windows: the
// hooks.json in the folder of %ProgramData%\OpenAI\Codex\config.toml. Codex reads it whether or not
// config.toml exists and treats every hook in it as managed, so it runs without the trust review a
// person's own hooks.json gets, and a person cannot turn it off.
//
// %ProgramData% is found as Codex finds it, through the known folder, and never through the
// ProgramData variable: a hook inherits the environment Codex runs in, which the person controls,
// and a variable pointing at a folder of their own would let them pass a forged file off as the
// managed one. The fallback, C:\ProgramData, is Codex's too.
func CodexManagedHooksPath() string {
	return filepath.Join(codexSystemDir(), "hooks.json")
}

// CodexRequirementsPath is the requirements.toml of Codex's system configuration layer on Windows,
// %ProgramData%\OpenAI\Codex\requirements.toml, whose requirements a person's config.toml and `-c`
// overrides cannot change. An administrator may move it with the RequirementsPath value of
// HKLM\SOFTWARE\Policies\OpenAI\Codex, which Codex reads first.
func CodexRequirementsPath() string {
	return filepath.Join(codexSystemDir(), "requirements.toml")
}

// codexSystemDir is %ProgramData%\OpenAI\Codex, found as CodexManagedHooksPath says.
func codexSystemDir() string {
	programData, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil || programData == "" {
		programData = `C:\ProgramData`
	}
	return filepath.Join(programData, "OpenAI", "Codex")
}
