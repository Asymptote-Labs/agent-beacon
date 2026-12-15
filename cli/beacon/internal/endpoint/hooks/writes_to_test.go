package hooks

import (
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
	"time"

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

// A system uninstall asks TargetWritesTo of every account's home as root. A FIFO or a link to a
// device planted at a runtime's config path must be passed over, not read: reading would hang the
// uninstall or exhaust its memory.
func TestTargetWritesToPassesOverFIFOsAndDevices(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no FIFOs or /dev/zero on Windows")
	}
	for _, target := range Targets() {
		t.Run(target.Name, func(t *testing.T) {
			testenv.SetHome(t, t.TempDir())
			opts := RuntimeOptions{Level: LevelUser, LogPath: "/var/log/beacon-agent/runtime.jsonl", UserMode: true}
			path, err := target.Path(LevelUser)
			if err != nil || path == "" {
				t.Skipf("no path: %v", err)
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
