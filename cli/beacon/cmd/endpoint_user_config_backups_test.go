package cmd

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/userfile"
)

// On Windows the user-config action collapses backups as SYSTEM in the console user's profile. A
// timestamped backup the user replaced with a link to a protected file must not be copied, and a
// `.beacon.bak` link must not be written through.
func TestCollapseUserConfigBackupsInAnotherAccountsHomeRefusesLinks(t *testing.T) {
	base := t.TempDir()
	home := filepath.Join(base, "home")
	if err := os.Mkdir(home, 0o700); err != nil {
		t.Fatal(err)
	}
	previous := userfile.Anchor
	userfile.Anchor = func(string) (string, bool, error) { return home, true, nil }
	t.Cleanup(func() { userfile.Anchor = previous })

	protected := filepath.Join(base, "protected")
	if err := os.WriteFile(protected, []byte("protected\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := func(oldname, newname string) {
		if err := os.Symlink(oldname, newname); err != nil {
			if runtime.GOOS == "windows" {
				t.Skipf("symlinks need a privilege this account lacks: %v", err)
			}
			t.Fatal(err)
		}
	}
	path := filepath.Join(home, "settings.json")

	link(protected, path+".beacon.20991231T235959Z.bak")
	if err := collapseUserConfigBackups(path); err == nil {
		t.Fatal("collapse read a backup that links out of the home")
	}
	if _, err := os.Lstat(path + ".beacon.bak"); !os.IsNotExist(err) {
		t.Fatalf("collapse wrote a backup from a link out of the home: %v", err)
	}
	if err := os.Remove(path + ".beacon.20991231T235959Z.bak"); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(path+".beacon.20991231T235959Z.bak", []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	link(protected, path+".beacon.bak")
	if err := collapseUserConfigBackups(path); err == nil {
		t.Fatal("collapse wrote through a .beacon.bak that links out of the home")
	}
	if data, _ := os.ReadFile(protected); string(data) != "protected\n" {
		t.Fatalf("protected file changed: %q", data)
	}
}
