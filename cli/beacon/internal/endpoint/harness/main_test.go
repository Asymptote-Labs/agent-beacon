package harness

import (
	"os"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/hooks"
)

// TestMain clears CLAUDE_CONFIG_DIR and host managed hook paths so a developer's shell or
// machine-wide managed installs do not bleed into isolated harness discovery tests.
func TestMain(m *testing.M) {
	_ = os.Unsetenv("CLAUDE_CONFIG_DIR")
	hooks.ReplaceCopilotManagedForTests("", "")
	hooks.ReplaceCursorManagedForTests("", "")
	hooks.ReplaceGrokManagedForTests("", "")
	os.Exit(m.Run())
}
