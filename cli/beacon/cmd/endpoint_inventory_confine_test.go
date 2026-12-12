package cmd

import (
	"os"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionfs"
)

// The gate is inventoryScanPrivileged, not os.Geteuid: on Windows Geteuid is always -1, which left
// the LocalSystem inventory task reading the console user's profile unconfined.
func TestConfineInventoryScanFollowsThePrivilegeTest(t *testing.T) {
	home := t.TempDir()
	if os.Geteuid() == 0 {
		if err := os.Chown(home, 12345, 12345); err != nil {
			t.Fatal(err)
		}
	}
	if uid, err := sessionfs.OwnerUID(home); err != nil || uid == 0 {
		t.Skip("needs a home owned by an account other than root")
	}
	previous := inventoryScanPrivileged
	t.Cleanup(func() { inventoryScanPrivileged = previous })

	inventoryScanPrivileged = func(string) bool { return false }
	release, _, err := confineInventoryScan(home)
	if err != nil {
		t.Fatal(err)
	}
	if sessionfs.Active() {
		t.Fatal("an unprivileged scan was confined")
	}
	release()

	inventoryScanPrivileged = func(string) bool { return true }
	release, _, err = confineInventoryScan(home)
	if err != nil {
		t.Fatal(err)
	}
	if !sessionfs.Active() {
		t.Fatal("a privileged scan of another account's home was not confined")
	}
	release()
}
