package hooks

import (
	"path/filepath"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/embedded"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
)

func TestTextNamesLog(t *testing.T) {
	log := "/var/log/beacon-agent/runtime.jsonl"
	for text, want := range map[string]bool{
		`"command": "'/h/beacon-hooks' --platform claude --log '/var/log/beacon-agent/runtime.jsonl' --config '/etc/c.json' pre-tool"`: true,
		`["/h/beacon-hooks", "--platform", "opencode", "--log", "/var/log/beacon-agent/runtime.jsonl", "opencode-event"]`:              true,
		`command = "/h/beacon-hooks --platform kimi --log /var/log/beacon-agent/runtime.jsonl"`:                                        true,
		`--log "/var/log/beacon-agent/runtime.jsonl"`:                                                                                  true,
		`--log /var/log/beacon-agent/runtime.jsonl`:                                                                                    true,
		`--log '/var/log/beacon-agent/runtime.jsonl.1'`:                                                                                false,
		`--log '/var/log/beacon-agent/runtime.jsonl-other'`:                                                                            false,
		`--log-path '/var/log/beacon-agent/runtime.jsonl'`:                                                                             false,
		`--log '/home/a/.beacon/endpoint/logs/runtime.jsonl'`:                                                                          false,
		`echo /var/log/beacon-agent/runtime.jsonl`:                                                                                     false,
		`--log`: false,
		`--log '/tmp/x' then /var/log/beacon-agent/runtime.jsonl elsewhere`: false,
	} {
		if got := textNamesLog(text, log); got != want {
			t.Errorf("textNamesLog(%q) = %v, want %v", text, got, want)
		}
	}
	windows := `C:\ProgramData\Beacon\logs\runtime.jsonl`
	if !textNamesLog(`{"command": "'C:\\x\\beacon-hooks.exe' --log 'C:\\ProgramData\\Beacon\\logs\\runtime.jsonl'"}`, windows) {
		t.Error("a JSON-escaped Windows path was not found")
	}
}

// Every target Beacon can install reports, through TargetWritesTo, the log its hooks were installed
// with and no other, so a system uninstall finds whatever repair-installed wrote.
func TestTargetWritesToEveryTarget(t *testing.T) {
	if !embedded.HasEmbeddedBinary() {
		t.Skip("no hooks binary embedded; run make build-hooks-current")
	}
	if err := embedded.ValidateArchitecture(); err != nil {
		t.Skipf("embedded hooks binary is not usable here: %v", err)
	}
	for _, target := range Targets() {
		t.Run(target.Name, func(t *testing.T) {
			home := t.TempDir()
			testenv.SetHome(t, home)
			// Install writes for real: a path that follows XDG_CONFIG_HOME (set on GitHub's Linux
			// runners) would otherwise put hooks in the machine's own config.
			for _, name := range runtimePathEnv {
				t.Setenv(name, "")
			}
			systemLog := filepath.Join(t.TempDir(), "system", "runtime.jsonl")
			opts := RuntimeOptions{Level: LevelUser, LogPath: systemLog, UserMode: true}
			if _, err := target.Install(opts); err != nil {
				t.Skipf("install: %v", err)
			}
			assertPathIsStatusPath(t, target, opts)
			if path, ok := TargetWritesTo(target, opts, systemLog); !ok {
				t.Fatalf("hooks installed with --log %s are not found (path %q)", systemLog, path)
			}
			other := filepath.Join(home, ".beacon", "endpoint", "logs", "runtime.jsonl")
			if _, ok := TargetWritesTo(target, opts, other); ok {
				t.Fatalf("hooks installed with --log %s were reported as writing to %s", systemLog, other)
			}
		})
	}
}

// Path names the file Status reports on, at every level and whether or not anything is installed:
// TargetWritesTo reads what Path names and never calls Status.
func TestTargetPathIsStatusPath(t *testing.T) {
	for _, target := range Targets() {
		t.Run(target.Name, func(t *testing.T) {
			testenv.SetHome(t, t.TempDir())
			t.Chdir(t.TempDir())
			for _, level := range []Level{LevelUser, LevelProject} {
				if level == LevelProject && target.UserScopeOnly {
					continue
				}
				assertPathIsStatusPath(t, target, RuntimeOptions{Level: level, UserMode: true})
			}
		})
	}
}

func assertPathIsStatusPath(t *testing.T, target Target, opts RuntimeOptions) {
	t.Helper()
	if target.Path == nil {
		t.Fatalf("%s has no Path", target.Name)
	}
	path, err := target.Path(opts.Level)
	if err != nil {
		t.Fatalf("Path(%s): %v", opts.Level, err)
	}
	if status := target.Status(opts).Path; path != status {
		t.Fatalf("Path(%s) = %q, Status names %q", opts.Level, path, status)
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
