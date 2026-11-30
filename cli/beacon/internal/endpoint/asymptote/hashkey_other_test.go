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
