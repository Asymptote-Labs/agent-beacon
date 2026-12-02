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

// Settling the key follows the log's access both ways and keeps the key itself; with no key there
// is nothing to settle and none is made.
func TestSettlingTheSystemMetadataHashKeyFollowsTheLogWithoutMakingOne(t *testing.T) {
	gid := os.Getgid()
	prev := logReadersGID
	logReadersGID = func() (int, error) { return gid, nil }
	t.Cleanup(func() { logReadersGID = prev })
	path := filepath.Join(t.TempDir(), MetadataHashKeyFileName)
	if created, err := settleMetadataHashKey(path, false, false, false); err != nil || created {
		t.Fatalf("settle without a key = %t, %v", created, err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("settling made a key: %v", err)
	}
	if err := writeSystemMetadataHashKey(path, []byte(testHashKey+"\n"), false); err != nil {
		t.Fatal(err)
	}
	for _, restricted := range []bool{true, false, true} {
		if _, err := settleMetadataHashKey(path, false, restricted, false); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if want := map[bool]os.FileMode{false: 0o644, true: 0o640}[restricted]; info.Mode().Perm() != want {
			t.Fatalf("restricted=%t: mode %o, want %o", restricted, info.Mode().Perm(), want)
		}
		if key, err := ReadMetadataHashKey(path); err != nil || string(key) != testHashKey {
			t.Fatalf("restricted=%t: the key changed: %q, %v", restricted, key, err)
		}
	}
}
