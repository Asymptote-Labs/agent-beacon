//go:build !windows

package asymptote

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// The system key is readable by exactly whoever reads the runtime log: everyone beside a shared
// log, the readers group beside a restricted one.
func TestSystemMetadataHashKeyHasTheLogsReaders(t *testing.T) {
	gid := os.Getgid()
	prev := logReadersGID
	logReadersGID = func() (int, error) { return gid, nil }
	t.Cleanup(func() { logReadersGID = prev })
	for restricted, want := range map[bool]os.FileMode{false: 0o644, true: 0o640} {
		path := filepath.Join(t.TempDir(), MetadataHashKeyFileName)
		if err := writeSystemMetadataHashKey(path, []byte(testHashKey+"\n"), restricted); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != want || int(info.Sys().(*syscall.Stat_t).Gid) != gid && restricted {
			t.Errorf("restricted=%t: mode %o gid %d, want %o gid %d", restricted, info.Mode().Perm(), info.Sys().(*syscall.Stat_t).Gid, want, gid)
		}
		if key, err := ReadMetadataHashKey(path); err != nil || string(key) != testHashKey {
			t.Errorf("restricted=%t: read back %q, %v", restricted, key, err)
		}
	}
}

// Settling the key's access follows the log both ways by changing only the file's mode and group:
// it neither reads nor rewrites the file, so a key that is damaged still gets the log's access (and
// an install that switches the log never fails over it), and the file stays the same file.
func TestSettlingTheSystemMetadataHashKeyChangesOnlyItsAccess(t *testing.T) {
	gid := os.Getgid()
	prev := logReadersGID
	logReadersGID = func() (int, error) { return gid, nil }
	t.Cleanup(func() { logReadersGID = prev })
	path := filepath.Join(t.TempDir(), MetadataHashKeyFileName)
	if err := setSystemMetadataHashKeyAccess(path, true); !os.IsNotExist(err) {
		t.Fatalf("settle without a key = %v, want not-exist", err)
	}
	const damaged = "not a key, edited by hand\n"
	if err := os.WriteFile(path, []byte(damaged), 0o644); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, restricted := range []bool{true, false, true} {
		if err := setSystemMetadataHashKeyAccess(path, restricted); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if want := map[bool]os.FileMode{false: 0o644, true: 0o640}[restricted]; info.Mode().Perm() != want {
			t.Fatalf("restricted=%t: mode %o, want %o", restricted, info.Mode().Perm(), want)
		}
		if data, _ := os.ReadFile(path); string(data) != damaged || !os.SameFile(before, info) {
			t.Fatalf("restricted=%t: the file was rewritten", restricted)
		}
	}
}
