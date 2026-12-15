//go:build !windows

package hooks

import (
	"os"
	"path/filepath"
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
