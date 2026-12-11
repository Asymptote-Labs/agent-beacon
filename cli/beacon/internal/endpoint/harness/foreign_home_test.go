package harness

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/userfile"
)

// asForeignHome configures as root or SYSTEM would in a home another account controls: a system
// install, or the MSI's user-config action, writing the console user's settings.
func asForeignHome(t *testing.T) (home, outside string) {
	t.Helper()
	base := t.TempDir()
	home = filepath.Join(base, "home")
	if err := os.Mkdir(home, 0o700); err != nil {
		t.Fatal(err)
	}
	previous := userfile.Anchor
	userfile.Anchor = func(string) (string, bool, error) { return home, true, nil }
	t.Cleanup(func() { userfile.Anchor = previous })
	testenv.SetHome(t, home)
	t.Setenv("CODEX_HOME", "")
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	outside = filepath.Join(base, "LaunchDaemons", "x.plist")
	if err := os.MkdirAll(filepath.Dir(outside), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(outside, []byte("system file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return home, outside
}

func linkOrSkip(t *testing.T, oldname, newname string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(newname), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(oldname, newname); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlinks need a privilege this account lacks: %v", err)
		}
		t.Fatal(err)
	}
}

func assertOutsideUnchanged(t *testing.T, outside string) {
	t.Helper()
	data, err := os.ReadFile(outside)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "system file\n" {
		t.Fatalf("a privileged configure changed a file outside the home: %q", data)
	}
	entries, err := os.ReadDir(filepath.Dir(outside))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("a privileged configure created files outside the home: %v", entries)
	}
}

// The user links ~/.codex/config.toml to a system file and waits for root to configure Codex.
func TestConfigureCodexInAForeignHomeRefusesALinkOut(t *testing.T) {
	home, outside := asForeignHome(t)
	linkOrSkip(t, outside, filepath.Join(home, ".codex", "config.toml"))
	if _, err := ConfigureCodex(ConfigureOptions{Endpoint: "http://127.0.0.1:4317", UserMode: true}); err == nil {
		t.Fatal("ConfigureCodex wrote through a link out of the home")
	}
	assertOutsideUnchanged(t, outside)
}

// Or links the whole ~/.claude directory to a system directory.
func TestConfigureClaudeInAForeignHomeRefusesALinkedDirectory(t *testing.T) {
	home, outside := asForeignHome(t)
	linkOrSkip(t, filepath.Dir(outside), filepath.Join(home, ".claude"))
	if _, err := ConfigureClaude(ConfigureOptions{Endpoint: "http://127.0.0.1:4317", UserMode: true}); err == nil {
		t.Fatal("ConfigureClaude wrote into a linked directory out of the home")
	}
	assertOutsideUnchanged(t, outside)
}

// A real settings file still gets its backup and update, and the backup is a new file.
func TestConfigureClaudeInAForeignHomeStillWorks(t *testing.T) {
	home, _ := asForeignHome(t)
	path := filepath.Join(home, ".claude", "settings.json")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`{"theme":"dark"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if _, err := ConfigureClaude(ConfigureOptions{Endpoint: "http://127.0.0.1:4317", UserMode: true}); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(data), "127.0.0.1:4317") || !strings.Contains(string(data), "dark") {
		t.Fatalf("settings = %s, %v", data, err)
	}
	backups, _ := filepath.Glob(path + ".beacon.*.bak")
	if len(backups) != 2 {
		t.Fatalf("backups = %v, want one per configure", backups)
	}
}
