package hookcmd

import (
	"path/filepath"
	"strings"
	"testing"
)

// The runtimes' administrator files are found through the known folders, never the environment a
// person controls, and sit where Claude Code and Codex read them.
func TestWindowsAdministratorPathsIgnoreTheEnvironment(t *testing.T) {
	elsewhere := t.TempDir()
	t.Setenv("ProgramFiles", elsewhere)
	t.Setenv("ProgramData", elsewhere)
	for _, path := range []string{ClaudeManagedSettingsDir(), CodexRequirementsPath(), CodexManagedHooksPath()} {
		if strings.HasPrefix(strings.ToLower(path), strings.ToLower(elsewhere)) {
			t.Fatalf("%s follows the environment", path)
		}
	}
	if filepath.Base(ClaudeManagedSettingsDir()) != "ClaudeCode" {
		t.Fatalf("Claude Code's managed settings dir = %s", ClaudeManagedSettingsDir())
	}
	if filepath.Dir(CodexRequirementsPath()) != filepath.Dir(CodexManagedHooksPath()) ||
		!strings.HasSuffix(filepath.ToSlash(CodexRequirementsPath()), "OpenAI/Codex/requirements.toml") {
		t.Fatalf("Codex's requirements = %s, hooks = %s", CodexRequirementsPath(), CodexManagedHooksPath())
	}
}
