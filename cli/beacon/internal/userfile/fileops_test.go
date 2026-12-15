package userfile

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
)

// The hook installers' other calls refuse a link out of the home as reading and writing do: a
// lookup does not describe, a listing does not list, a chmod or a rename does not change, and a
// lock file is not opened, anything a link leads to outside it.
func TestPrivilegedFileOpsRefuseALinkOutOfTheHome(t *testing.T) {
	home, outside := privilegedHome(t)
	dir := filepath.Join(home, ".cursor")
	symlinkOrSkip(t, filepath.Dir(outside), dir)
	linked := filepath.Join(dir, "protected.conf")

	if _, err := Stat(linked); err == nil {
		t.Fatal("Stat followed a link out of the home")
	}
	if _, err := ReadDir(dir); err == nil {
		t.Fatal("ReadDir listed a directory out of the home")
	}
	if err := Chmod(linked, 0o666); err == nil {
		t.Fatal("Chmod changed a file out of the home")
	}
	if f, err := OpenFile(linked+".lock", os.O_CREATE|os.O_RDWR, 0o600); err == nil {
		_ = f.Close()
		t.Fatal("OpenFile created a lock file out of the home")
	}
	if f, err := CreateTemp(dir, ".hooks.json.beacon-*"); err == nil {
		_ = f.Close()
		t.Fatal("CreateTemp created a file out of the home")
	}
	if err := Rename(filepath.Join(home, "missing"), linked); err == nil {
		t.Fatal("Rename replaced a file out of the home")
	}
	if err := Rename(filepath.Join(home, "x"), outside); !errors.Is(err, ErrOutsideHome) {
		t.Fatalf("Rename onto a path outside the home = %v, want ErrOutsideHome", err)
	}
	assertUnchanged(t, outside)
	if info, err := os.Stat(outside); err != nil || (testenv.HasPOSIXFileModes() && info.Mode().Perm() != 0o600) {
		t.Fatalf("file outside the home was re-permissioned: %v %v", info.Mode(), err)
	}
	entries, err := os.ReadDir(filepath.Dir(outside))
	if err != nil || len(entries) != 1 {
		t.Fatalf("files were created outside the home: %v %v", entries, err)
	}
}

func TestPrivilegedChmodRefusesAHardLink(t *testing.T) {
	testenv.RequirePOSIXFileModes(t)
	home, outside := privilegedHome(t)
	settings := filepath.Join(home, "crush.json")
	if err := os.Link(outside, settings); err != nil {
		t.Fatal(err)
	}
	if err := Chmod(settings, 0o644); err == nil {
		t.Fatal("Chmod re-permissioned a file hard-linked to one outside the home")
	}
	if info, _ := os.Stat(outside); info.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v", info.Mode().Perm())
	}
}

// The atomic replace a hook installer makes (a temporary file beside the config, renamed over it)
// works inside the home, and the listing is sorted as os.ReadDir sorts it.
func TestPrivilegedFileOpsWorkInsideTheHome(t *testing.T) {
	home, _ := privilegedHome(t)
	dir := filepath.Join(home, ".config", "crush")
	if err := MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(dir, "crush.json")
	if err := WriteFile(config, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	tmp, err := CreateTemp(dir, ".crush.json.beacon-*")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tmp.Write([]byte(`{"hooks":{}}`)); err != nil {
		t.Fatal(err)
	}
	if err := tmp.Close(); err != nil {
		t.Fatal(err)
	}
	if err := Chmod(tmp.Name(), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Rename(tmp.Name(), config); err != nil {
		t.Fatal(err)
	}
	if data, err := ReadFile(config); err != nil || string(data) != `{"hooks":{}}` {
		t.Fatalf("config = %q, %v", data, err)
	}
	lock, err := OpenFile(config+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_ = lock.Close()
	entries, err := ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	if len(names) != 2 || names[0] != "crush.json" || names[1] != "crush.json.lock" {
		t.Fatalf("entries = %v", names)
	}
	if info, err := Stat(config); err != nil || info.Size() != int64(len(`{"hooks":{}}`)) {
		t.Fatalf("Stat = %v, %v", info, err)
	}
	if info, err := Lstat(config); err != nil || !info.Mode().IsRegular() {
		t.Fatalf("Lstat = %v, %v", info, err)
	}
	if _, err := Stat(filepath.Join(dir, "missing")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("Stat of a missing file = %v, want ErrNotExist", err)
	}
}
