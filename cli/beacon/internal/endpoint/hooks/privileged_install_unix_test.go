//go:build !windows

package hooks

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/userfile"
)

// A privileged process (root, or SYSTEM in a Windows profile) installs and removes the hooks in a
// home another account controls: the Windows per-user step and the scheduled refresh do. That
// account can make a runtime's config a link to a file outside the home; no install or uninstall
// may then change that file or write beside it. userfile.Anchor stands in for being privileged.
func TestPrivilegedHookInstallsDoNotWriteThroughALinkOutOfTheHome(t *testing.T) {
	for _, target := range Targets() {
		t.Run(target.Name, func(t *testing.T) {
			base := t.TempDir()
			home := filepath.Join(base, "home")
			if err := os.Mkdir(home, 0o700); err != nil {
				t.Fatal(err)
			}
			testenv.SetHome(t, home)
			for _, name := range runtimePathEnv {
				t.Setenv(name, "")
			}
			t.Chdir(home)
			path, err := target.Path(LevelUser)
			if err != nil || path == "" {
				t.Skipf("no path: %v", err)
			}
			if rel, err := filepath.Rel(home, path); err != nil || strings.HasPrefix(rel, "..") {
				t.Fatalf("%s resolves to %s, outside the test's home", target.Name, path)
			}
			outsideDir := filepath.Join(base, "system")
			if err := os.Mkdir(outsideDir, 0o700); err != nil {
				t.Fatal(err)
			}
			// The config leads out of the home; for OpenClaw, whose path is the plugin directory,
			// that directory does.
			outside := filepath.Join(outsideDir, filepath.Base(path))
			outsideFile := outside
			if target.Name == "openclaw" {
				if err := os.Mkdir(outside, 0o700); err != nil {
					t.Fatal(err)
				}
				outsideFile = filepath.Join(outside, "index.ts")
			}
			if err := os.WriteFile(outsideFile, []byte("system file\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(outside, path); err != nil {
				t.Fatal(err)
			}
			previous := userfile.Anchor
			userfile.Anchor = func(string) (string, bool, error) { return home, true, nil }
			t.Cleanup(func() { userfile.Anchor = previous })

			opts := RuntimeOptions{Level: LevelUser, LogPath: filepath.Join(home, ".beacon", "endpoint", "logs", "runtime.jsonl"), UserMode: true}
			_, _ = target.Install(opts)
			_, _ = target.Uninstall(opts)

			userfile.Anchor = previous
			data, err := os.ReadFile(outsideFile)
			if err != nil || string(data) != "system file\n" {
				t.Fatalf("the file outside the home was changed: %q, %v", data, err)
			}
			entries, err := os.ReadDir(filepath.Dir(outsideFile))
			if err != nil || len(entries) != 1 {
				var names []string
				for _, entry := range entries {
					names = append(names, entry.Name())
				}
				t.Fatalf("files were written outside the home: %v, %v", names, err)
			}
		})
	}
}
