package hooks

import (
	"os"
	"testing"
)

// TestMain clears CLAUDE_CONFIG_DIR, which a developer's shell may set. Claude Code's user-level
// settings path follows it, and the tests here assume ~/.claude unless they set it themselves.
func TestMain(m *testing.M) {
	_ = os.Unsetenv("CLAUDE_CONFIG_DIR")
	// Managed hooks are off unless a test turns them on, so system hook files on the machine
	// running the tests cannot change what a user-level install does.
	ReplaceCodexManagedForTests("", "")
	ReplaceCopilotManagedForTests("", "")
	ReplaceClaudeManagedForTests("")
	ReplaceCursorManagedForTests("", "")
	ReplaceGrokManagedForTests("", "")
	// The Claude Code on the machine running the tests cannot change which hooks an install writes.
	installedClaudeVersions = func() []string { return nil }
	// The tests are an ordinary account's installs unless one says otherwise: Windows CI runs elevated,
	// where an installer runs no program it finds and never writes Claude Code's PermissionDenied.
	privilegedOnWindows = func() bool { return false }
	os.Exit(m.Run())
}
