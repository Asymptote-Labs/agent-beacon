package logging

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon-hooks/internal/agentproc"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/activesession"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/localingest"
)

// TestMain keeps the active-session record every endpoint event updates out of the real home
// directory; tests that check it point BEACON_ACTIVE_SESSIONS_FILE somewhere of their own.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "beacon-hooks-active-")
	if err != nil {
		panic(err)
	}
	os.Setenv(activesession.PathEnv, filepath.Join(dir, activesession.FileName))
	// Auto-share is off unless a test turns it on in a settings file of its own.
	settingsPath := filepath.Join(dir, "share-settings.json")
	ShareSettingsPath = func() string { return settingsPath }
	// Never send to a real collector's ingest socket, which a developer's restricted-mode machine
	// has; tests that exercise the socket start a server of their own.
	EndpointIngest = localingest.Deliverer{
		Client: localingest.Client{SocketPath: filepath.Join(dir, "no-ingest.sock")},
		Spool:  localingest.Spool{Dir: filepath.Join(dir, "spool")},
	}
	// The terminal or IDE a suite runs in must not become every event's launch surface or user agent.
	// Nor must the agent that runs it.
	FindAgent = func(string) agentproc.Agent {
		return agentproc.Agent{Environments: []func(string) string{os.Getenv}}
	}
	for _, key := range []string{"TERM_PROGRAM", "TERM_PROGRAM_VERSION", "ORCA_STRUCTURED_SESSION", "ORCA_AGENT_PANE", "ORCA_PANE_KEY", "ORCA_APP_VERSION", "CLAUDE_CODE_ENTRYPOINT",
		"VSCODE_GIT_ASKPASS_NODE", "VSCODE_GIT_ASKPASS_MAIN", "CURSOR_TRACE_ID", "__CFBundleIdentifier", "TERMINAL_EMULATOR",
		"WT_SESSION", "VTE_VERSION", "KONSOLE_VERSION", "KITTY_WINDOW_ID", "ALACRITTY_WINDOW_ID", "SSH_TTY"} {
		os.Unsetenv(key)
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}
