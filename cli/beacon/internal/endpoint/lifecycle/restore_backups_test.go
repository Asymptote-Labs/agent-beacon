package lifecycle

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/userfile"
)

// A system uninstall or rollback restores backups as root, by paths recorded in the manifest, in
// a directory the user controls. A backup or target the user has since replaced with a link to a
// system file must not be read or written through.
func TestRestoreBackupsInAnotherAccountsHomeRefusesLinks(t *testing.T) {
	base := t.TempDir()
	home := filepath.Join(base, "home")
	if err := os.Mkdir(home, 0o700); err != nil {
		t.Fatal(err)
	}
	previous := userfile.Anchor
	userfile.Anchor = func(string) (string, bool, error) { return home, true, nil }
	t.Cleanup(func() { userfile.Anchor = previous })

	secret := filepath.Join(base, "shadow")
	daemon := filepath.Join(base, "x.plist")
	for path, body := range map[string]string{secret: "root only\n", daemon: "system file\n"} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	link := func(oldname, newname string) {
		if err := os.Symlink(oldname, newname); err != nil {
			if runtime.GOOS == "windows" {
				t.Skipf("symlinks need a privilege this account lacks: %v", err)
			}
			t.Fatal(err)
		}
	}
	// Backup is a link to a root-only file: its contents must not land in the user's file.
	readTarget := filepath.Join(home, "settings.json")
	link(secret, readTarget+".beacon.bak")
	// Target is a link to a system file: the user's backup must not be written over it.
	writeTarget := filepath.Join(home, "config.toml")
	if err := os.WriteFile(writeTarget+".beacon.bak", []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	link(daemon, writeTarget)

	restoreBackups([]string{readTarget + ".beacon.bak", writeTarget + ".beacon.bak"})

	if _, err := os.Stat(readTarget); !os.IsNotExist(err) {
		t.Fatalf("a root-only file was restored into the home: %v", err)
	}
	if data, _ := os.ReadFile(daemon); string(data) != "system file\n" {
		t.Fatalf("restore wrote through a link to a system file: %q", data)
	}
}
