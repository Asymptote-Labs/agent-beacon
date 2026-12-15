//go:build !windows

package hooks

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
)

// A system uninstall asks TargetWritesTo of every account's home as root. A FIFO or a link to a
// device planted at a runtime's config path must be passed over, not read: reading would hang the
// uninstall or exhaust its memory.
func TestTargetWritesToPassesOverFIFOsAndDevices(t *testing.T) {
	for _, target := range Targets() {
		t.Run(target.Name, func(t *testing.T) {
			home := t.TempDir()
			testenv.SetHome(t, home)
			// The paths follow these as well as the home, and CI sets some (GitHub's Ubuntu runners
			// set XDG_CONFIG_HOME to the runner's own ~/.config): left alone, this test planted FIFOs
			// in, and removed, the runner's real config files.
			for _, name := range runtimePathEnv {
				t.Setenv(name, "")
			}
			opts := RuntimeOptions{Level: LevelUser, LogPath: "/var/log/beacon-agent/runtime.jsonl", UserMode: true}
			path, err := target.Path(LevelUser)
			if err != nil || path == "" {
				t.Skipf("no path: %v", err)
			}
			// Never plant or remove anything outside this test's home, whatever a new variable does.
			if rel, err := filepath.Rel(home, path); err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				t.Fatalf("%s resolves to %s, outside the test's home; clear the variable that moved it in runtimePathEnv", target.Name, path)
			}
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			for name, plant := range map[string]func() error{
				"fifo":     func() error { return syscall.Mkfifo(path, 0o600) },
				"dev/zero": func() error { return os.Symlink("/dev/zero", path) },
			} {
				_ = os.RemoveAll(path)
				if err := plant(); err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				done := make(chan bool, 1)
				go func() {
					_, ok := TargetWritesTo(target, opts, opts.LogPath)
					done <- ok
				}()
				select {
				case ok := <-done:
					if ok {
						t.Fatalf("%s at %s was reported as writing to the log", name, path)
					}
				case <-time.After(5 * time.Second):
					t.Fatalf("TargetWritesTo did not return with a %s at %s", name, path)
				}
			}
		})
	}
}

// runtimePathEnv is every variable a runtime's config path follows besides the home.
var runtimePathEnv = []string{
	"AUGGIE_CODING_AGENT_DIR", "AUGMENT_CACHE_DIR", "CLAUDE_CONFIG_DIR", "CLINE_DIR", "CODEX_HOME",
	"COPILOT_HOME", "CORTEX_HOME", "CRUSH_GLOBAL_CONFIG", "CURSOR_CONFIG_DIR", "DSH_HOME",
	"GEMINI_CLI_HOME", "GOOSE_PATH_ROOT", "HERMES_DATA_DIR_SUFFIX", "HERMES_HOME", "JUNIE_HOME",
	"KILO_CONFIG_DIR", "KIMI_CODE_HOME", "KIRO_HOME", "OH_PERSISTENCE_DIR", "OMO_CODING_AGENT_DIR",
	"OMP_PROFILE", "OPENCLAW_CONFIG_PATH", "OPENCLAW_STATE_DIR", "OPENCODE_CONFIG_DIR",
	"ORCA_CLAUDE_INJECTED_CONFIG_DIR", "ORCA_CLAUDE_USER_CONFIG_DIR", "ORCA_CODEX_HOME",
	"PI_CODING_AGENT_DIR", "PI_CONFIG_DIR", "PI_PROFILE", "PRIME_AGENT_CODING_AGENT_DIR", "QWEN_HOME",
	"SENPI_CODING_AGENT_DIR", "SNOWFLAKE_HOME", "VIBE_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME",
	"XDG_STATE_HOME",
}
