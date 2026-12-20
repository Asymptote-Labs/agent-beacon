//go:build !windows

package userfile

import (
	"errors"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"syscall"
	"testing"
)

const (
	aliceUID = 12345
	aliceGID = 23456
)

// aliceHome is a home another account owns, as a system install run with sudo on macOS finds it in
// HOME (#1873).
func aliceHome(t *testing.T) string {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	// Not under t.TempDir(), which is in world-writable /tmp: a root access is confined to the first
	// directory another account can write, and that would be /tmp rather than this home.
	root, err := user.LookupId("0")
	if err != nil || root.HomeDir == "" {
		t.Skipf("no home for root: %v", err)
	}
	base, err := os.MkdirTemp(root.HomeDir, "userfile-handover-")
	if err != nil {
		t.Skipf("no root-only directory to make a home in: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	home := filepath.Join(base, "alice")
	if err := os.Mkdir(home, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(home, aliceUID, aliceGID); err != nil {
		t.Fatal(err)
	}
	return home
}

func ownerAndGroup(t *testing.T, path string) (uint32, uint32) {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	st := info.Sys().(*syscall.Stat_t)
	return st.Uid, st.Gid
}

func requireAlices(t *testing.T, paths ...string) {
	t.Helper()
	for _, path := range paths {
		if uid, gid := ownerAndGroup(t, path); uid != aliceUID || gid != aliceGID {
			t.Errorf("%s is owned by %d:%d; want the home's owner %d:%d", path, uid, gid, aliceUID, aliceGID)
		}
	}
}

// What root creates in another account's home is that account's: the directories on the way, a
// new config, a backup, a temp file and a file opened with O_CREATE.
func TestRootHandsWhatItCreatesToTheHomesOwner(t *testing.T) {
	home := aliceHome(t)
	codex := filepath.Join(home, ".codex")
	nested := filepath.Join(home, ".config", "beacon", "deep")
	for _, dir := range []string{codex, nested} {
		if err := MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	config := filepath.Join(codex, "config.toml")
	if err := WriteFile(config, []byte("[otel]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	backup := config + ".beacon.20261212T132850Z.bak"
	if err := CreateExclusive(backup, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	opened, err := OpenFile(filepath.Join(codex, "hooks.json"), os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_ = opened.Close()
	temp, err := CreateTemp(codex, "hooks.json.*.tmp")
	if err != nil {
		t.Fatal(err)
	}
	_ = temp.Close()
	requireAlices(t, codex, config, backup, opened.Name(), temp.Name(),
		filepath.Join(home, ".config"), filepath.Join(home, ".config", "beacon"), nested)
}

// A file or directory that was there before keeps its owner: only what this call created changes
// hands, so nothing root put there on purpose is given away.
func TestRootLeavesWhatWasThereAlone(t *testing.T) {
	home := aliceHome(t)
	rootDir := filepath.Join(home, ".rootdir")
	if err := os.Mkdir(rootDir, 0o755); err != nil {
		t.Fatal(err)
	}
	rootFile := filepath.Join(rootDir, "config.toml")
	if err := os.WriteFile(rootFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteFile(rootFile, []byte("y"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := MkdirAll(filepath.Join(rootDir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{rootDir, rootFile} {
		if uid, _ := ownerAndGroup(t, path); uid != 0 {
			t.Errorf("%s changed owner to %d; it was there before", path, uid)
		}
	}
	// The directory MkdirAll did create under it is still the home owner's.
	requireAlices(t, filepath.Join(rootDir, "sub"))
}

// A hard link to a root-only file is still refused before anything is written or handed over.
func TestRootHandsNothingOverThroughAHardLink(t *testing.T) {
	home := aliceHome(t)
	outside := filepath.Join(filepath.Dir(home), "shadow")
	if err := os.WriteFile(outside, []byte("root only\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	linked := filepath.Join(home, "config.toml")
	if err := os.Link(outside, linked); err != nil {
		t.Skipf("cannot make a hard link here: %v", err)
	}
	if err := WriteFile(linked, []byte("payload"), 0o600); err == nil {
		t.Fatal("root wrote through a hard link")
	}
	if uid, _ := ownerAndGroup(t, outside); uid != 0 {
		t.Fatalf("a root-only file changed owner to %d", uid)
	}
}

// A directory root owns that others may write (/tmp) is no one's: what root creates there stays
// root's.
func TestRootHandsNothingToAWorldWritableRootDirectory(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	shared := filepath.Join(t.TempDir(), "shared")
	if err := os.Mkdir(shared, 0o777|fs.ModeSticky); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(shared, 0o777|fs.ModeSticky); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(shared, "file")
	if err := WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if uid, _ := ownerAndGroup(t, path); uid != 0 {
		t.Fatalf("root handed a file in a shared directory to %d", uid)
	}
	if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
		t.Fatal("file was not written")
	}
}

// HandBack gives back a file or directory an earlier run left root's in the home, and nothing
// that could reach anything else: not a link, a FIFO, or a second name for a file outside.
func TestHandBackOnlyGivesBackWhatRootLeftInTheHome(t *testing.T) {
	home := aliceHome(t)
	dir := filepath.Join(home, ".codex")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(config, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{dir, config} {
		if ok, err := HandBack(path); !ok || err != nil {
			t.Fatalf("HandBack(%s) = %v, %v", path, ok, err)
		}
	}
	requireAlices(t, dir, config)
	// Already Alice's: nothing to do.
	if ok, err := HandBack(config); ok || err != nil {
		t.Fatalf("HandBack of Alice's own file = %v, %v", ok, err)
	}
	if ok, _ := HandBack(home); ok {
		t.Fatal("HandBack changed the home itself")
	}

	outside := filepath.Join(filepath.Dir(home), "shadow")
	if err := os.WriteFile(outside, []byte("root only\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "linked.toml")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	candidates := []string{link, fifo, filepath.Join(home, "missing")}
	hard := filepath.Join(dir, "hard.toml")
	if err := os.Link(outside, hard); err == nil {
		candidates = append(candidates, hard)
	}
	for _, path := range candidates {
		if ok, _ := HandBack(path); ok {
			t.Errorf("HandBack(%s) gave it back", path)
		}
	}
	if uid, _ := ownerAndGroup(t, outside); uid != 0 {
		t.Fatalf("a root-only file outside the home changed owner to %d", uid)
	}
	if uid, _ := ownerAndGroup(t, link); uid != 0 {
		t.Fatalf("the link itself changed owner to %d", uid)
	}
}

// When the home's filesystem refuses the hand-over, the call fails and leaves nothing it created:
// an empty root-owned file is what the hand-over prevents, and a later write would find it there
// and never hand it over.
func TestFailedHandOverLeavesNothingBehind(t *testing.T) {
	home := aliceHome(t)
	prev := chownFile
	t.Cleanup(func() { chownFile = prev })
	chownFile = func(*os.File, int, int) error { return syscall.EPERM }

	codex := filepath.Join(home, ".codex")
	if err := MkdirAll(filepath.Join(codex, "deep"), 0o755); !errors.Is(err, syscall.EPERM) {
		t.Fatalf("MkdirAll err = %v, want EPERM", err)
	}
	if _, err := os.Lstat(codex); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("MkdirAll left %s behind: %v", codex, err)
	}
	config := filepath.Join(home, "config.toml")
	if err := WriteFile(config, []byte("x"), 0o600); !errors.Is(err, syscall.EPERM) {
		t.Fatalf("WriteFile err = %v, want EPERM", err)
	}
	backup := filepath.Join(home, "config.toml.beacon.bak")
	if err := CreateExclusive(backup, []byte("x"), 0o600); !errors.Is(err, syscall.EPERM) {
		t.Fatalf("CreateExclusive err = %v, want EPERM", err)
	}
	opened := filepath.Join(home, "hooks.json")
	if f, err := OpenFile(opened, os.O_WRONLY|os.O_CREATE, 0o600); !errors.Is(err, syscall.EPERM) {
		if f != nil {
			_ = f.Close()
		}
		t.Fatalf("OpenFile err = %v, want EPERM", err)
	}
	for _, path := range []string{config, backup, opened} {
		if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s was left behind: %v", path, err)
		}
	}
}
