//go:build !windows

package cmd

import (
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"syscall"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
)

// nobodysHome is a home owned by an account other than root, as root finds HOME under sudo on
// macOS. Root only: CI's Linux job is not root, and these run where it is.
func nobodysHome(t *testing.T) (string, *user.User) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	nobody, err := user.Lookup("nobody")
	if err != nil {
		t.Skipf("no nobody account: %v", err)
	}
	uid, _ := strconv.Atoi(nobody.Uid)
	gid, _ := strconv.Atoi(nobody.Gid)
	if uid == 0 {
		t.Skip("nobody is uid 0 here")
	}
	// Not under t.TempDir(), which is in world-writable /tmp: userfile confines a root access to the
	// first directory another account can write, and that would be /tmp, not this home.
	base, err := os.MkdirTemp(rootOnlyTestDir(t), "home")
	if err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(base, "nobody")
	if err := os.Mkdir(home, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(home, uid, gid); err != nil {
		t.Fatal(err)
	}
	return home, nobody
}

func rootOnlyTestDir(t *testing.T) string {
	t.Helper()
	// Root's own home: like the directory a home under /Users or /home is in, no other account can
	// write it (the temp directories are world-writable).
	root, err := user.LookupId("0")
	if err != nil || root.HomeDir == "" {
		t.Skipf("no home for root: %v", err)
	}
	dir, err := os.MkdirTemp(root.HomeDir, "beacon-1873-")
	if err != nil {
		t.Skipf("no root-only directory to make a home in: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func ownerUID(t *testing.T, path string) uint32 {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.Sys().(*syscall.Stat_t).Uid
}

// The real homePerson: root with HOME a home another account owns is that account's run, and
// sudo run by someone else is refused rather than guessed at.
func TestHomePersonIsTheHomesOwner(t *testing.T) {
	home, nobody := nobodysHome(t)
	testenv.SetHome(t, home)
	t.Setenv("SUDO_USER", "")
	prevLookup := lookupConsoleUser
	t.Cleanup(func() { lookupConsoleUser = prevLookup })
	lookupConsoleUser = func(name string) (consoleUserInfo, bool, error) {
		return consoleUserInfo{Username: name, HomeDir: "/elsewhere"}, true, nil
	}
	person, ok, err := defaultHomePerson()
	if err != nil || !ok || person.Username != nobody.Username || person.HomeDir != home {
		t.Fatalf("defaultHomePerson = %+v, %v, %v; want %s in %s", person, ok, err, nobody.Username, home)
	}
	t.Setenv("SUDO_USER", nobody.Username)
	if _, ok, err := defaultHomePerson(); !ok || err != nil {
		t.Fatalf("sudo by the home's owner: %v, %v", ok, err)
	}
	t.Setenv("SUDO_USER", "someone-else")
	if _, ok, err := defaultHomePerson(); ok || err == nil {
		t.Fatalf("sudo by someone else: ok=%v err=%v; want a refusal", ok, err)
	}
	// A home root owns is root's: nobody to hand anything to.
	t.Setenv("SUDO_USER", "")
	testenv.SetHome(t, rootOnlyTestDir(t))
	if _, ok, err := defaultHomePerson(); ok || err != nil {
		t.Fatalf("root's own directory: ok=%v err=%v", ok, err)
	}
}

// What an earlier Beacon install left root's in a person's home is given back to them before a step
// runs as them: Codex's config, its hooks and backups, and the directory they are in. Nothing
// else changes hands: a link to a root file, a root file Beacon does not write, the home itself.
func TestHandBackGivesBackWhatAnEarlierInstallLeftRoots(t *testing.T) {
	home, nobody := nobodysHome(t)
	t.Setenv("CODEX_HOME", "")
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	codex := filepath.Join(home, ".codex")
	if err := os.Mkdir(codex, 0o755); err != nil {
		t.Fatal(err)
	}
	left := []string{
		filepath.Join(codex, "config.toml"),
		filepath.Join(codex, "hooks.json"),
		filepath.Join(codex, "config.toml.beacon.20261212T132850Z.bak"),
	}
	for _, path := range left {
		if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// ~/.claude/settings.json is a link (root's, as a planted one could be) to a root-only file.
	claude := filepath.Join(home, ".claude")
	if err := os.Mkdir(claude, 0o755); err != nil {
		t.Fatal(err)
	}
	secret := filepath.Join(filepath.Dir(home), "secret")
	if err := os.WriteFile(secret, []byte("root only"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(claude, "settings.json")); err != nil {
		t.Fatal(err)
	}
	unrelated := filepath.Join(codex, "auth.json")
	if err := os.WriteFile(unrelated, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	given := defaultHandBackRuntimeFiles(consoleUserInfo{Username: nobody.Username, HomeDir: home})

	uid, _ := strconv.Atoi(nobody.Uid)
	for _, path := range append([]string{codex, claude}, left...) {
		if got := ownerUID(t, path); int(got) != uid {
			t.Errorf("%s is still owned by %d", path, got)
		}
		if !slices.Contains(given, path) {
			t.Errorf("%s not reported as given back: %v", path, given)
		}
	}
	for _, path := range []string{secret, unrelated, filepath.Join(claude, "settings.json")} {
		if got := ownerUID(t, path); got != 0 {
			t.Errorf("%s changed hands to %d", path, got)
		}
	}
	if got := ownerUID(t, home); int(got) != uid {
		t.Errorf("home owner changed to %d", got)
	}
	// Run again, nothing is left to give back.
	if again := defaultHandBackRuntimeFiles(consoleUserInfo{Username: nobody.Username, HomeDir: home}); len(again) != 0 {
		t.Fatalf("second run gave back %v", again)
	}
}
