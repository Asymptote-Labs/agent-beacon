package hooks

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
)

func TestCrushUninstallOnAnEmptyHomeCreatesNothing(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	t.Setenv("CRUSH_GLOBAL_CONFIG", "")
	t.Setenv("XDG_CONFIG_HOME", "")
	if _, err := UninstallCrush(CrushOptions{UserMode: true}); err != nil {
		t.Fatal(err)
	}
	_ = CrushHookStatus(CrushOptions{UserMode: true})
	_ = IsCrushInstalled(CrushOptions{UserMode: true})
	if _, err := os.Lstat(filepath.Join(home, ".config", "crush")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("~/.config/crush exists after uninstall/status (err %v)", err)
	}
	if _, err := os.Lstat(filepath.Join(home, ".config")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("~/.config created (err %v)", err)
	}
}

func TestCrushRefusesACaseVariantOfHooks(t *testing.T) {
	for _, key := range []string{"Hooks", "HOOKS", "hOoks"} {
		t.Run(key, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "crush.json")
			original := `{"` + key + `": {"PreToolUse": [{"command": "x"}]}}` + "\n"
			if err := os.WriteFile(path, []byte(original), 0o600); err != nil {
				t.Fatal(err)
			}
			err := installCrushHooks(path, crushTestBinary, crushTestLog, crushTestConfig)
			var unreadable *UnreadableConfigError
			if !errors.As(err, &unreadable) || !strings.Contains(err.Error(), key) {
				t.Fatalf("err = %v, want UnreadableConfigError naming %q", err, key)
			}
			if data, _ := os.ReadFile(path); string(data) != original {
				t.Fatalf("file changed: %s", data)
			}
		})
	}
	// Exact `hooks` beside a variant is refused too: Go's decoder would merge both.
	path := filepath.Join(t.TempDir(), "crush.json")
	_ = os.WriteFile(path, []byte(`{"hooks": {}, "Hooks": {}}`), 0o600)
	if err := installCrushHooks(path, crushTestBinary, crushTestLog, crushTestConfig); err == nil {
		t.Fatal("hooks beside Hooks accepted")
	}
}

func TestCrushLocksTheUnresolvedPathAndWritesTheTarget(t *testing.T) {
	testenv.RequirePOSIXFileModes(t)
	dir := t.TempDir()
	targetDir := filepath.Join(dir, "dotfiles")
	_ = os.Mkdir(targetDir, 0o700)
	target := filepath.Join(targetDir, "crush.json")
	if err := os.WriteFile(target, []byte(crushGoldenExisting), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "crush.json")
	if err := os.Symlink(target, link); err != nil {
		t.Skip(err)
	}
	if err := installCrushHooks(link, crushTestBinary, crushTestLog, crushTestConfig); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(link + ".lock"); err != nil {
		t.Fatalf("lock beside the link (as Crush locks it) missing: %v", err)
	}
	if _, err := os.Stat(target + ".lock"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("lock beside the target created: %v", err)
	}
	if data, _ := os.ReadFile(target); !strings.Contains(string(data), crushSubcommand) {
		t.Fatal("target not written")
	}
}

func TestCrushKeepsOnlyTheNewestThreeBackups(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crush.json")
	if err := os.WriteFile(path, []byte(crushGoldenExisting), 0o600); err != nil {
		t.Fatal(err)
	}
	// Someone else's backup is never touched.
	foreign := path + ".bak"
	_ = os.WriteFile(foreign, []byte("x"), 0o600)
	for i := 0; i < 6; i++ {
		bin := crushTestBinary
		if i%2 == 1 {
			bin = "/opt/other/beacon-hooks"
		}
		if err := installCrushHooks(path, bin, crushTestLog, crushTestConfig); err != nil {
			t.Fatal(err)
		}
	}
	backups, _ := filepath.Glob(path + ".beacon.*.bak")
	if len(backups) != crushBackupsKept {
		t.Fatalf("backups = %v, want %d", backups, crushBackupsKept)
	}
	// The kept ones are the newest: the very first backup (the untouched golden file, with no
	// Beacon hooks in it) is gone.
	for _, backup := range backups {
		if data, _ := os.ReadFile(backup); !strings.Contains(string(data), crushSubcommand) {
			t.Fatalf("oldest backup %s was kept", backup)
		}
	}
	if _, err := os.Stat(foreign); err != nil {
		t.Fatal("a backup Beacon did not write was removed")
	}
}
