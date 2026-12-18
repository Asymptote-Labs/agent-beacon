package hooks

import (
	"os"
	"testing"
)

// TestMain clears CLAUDE_CONFIG_DIR, which a developer's shell may set. Claude Code's user-level
// settings path follows it, and the tests here assume ~/.claude unless they set it themselves.
func TestMain(m *testing.M) {
	_ = os.Unsetenv("CLAUDE_CONFIG_DIR")
	// Managed Codex and Claude hooks are off unless a test turns them on, so files on the
	// machine running the tests cannot change what a user-level install does.
	ReplaceCodexManagedForTests("", "")
	ReplaceClaudeManagedForTests("")
	os.Exit(m.Run())
}
