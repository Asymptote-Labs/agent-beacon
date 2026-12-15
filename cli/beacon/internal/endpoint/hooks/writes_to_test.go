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
			systemLog := filepath.Join(t.TempDir(), "system", "runtime.jsonl")
			opts := RuntimeOptions{Level: LevelUser, LogPath: systemLog, UserMode: true}
			if _, err := target.Install(opts); err != nil {
				t.Skipf("install: %v", err)
			}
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
