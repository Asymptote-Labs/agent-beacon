package userfile

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
)

// privilegedHome runs the test as if this process were root or SYSTEM writing into a home it does
// not own: a fresh home, and a file outside it that the home's owner must not be able to reach.
func privilegedHome(t *testing.T) (home, outside string) {
	t.Helper()
	base := t.TempDir()
	home = filepath.Join(base, "home")
	if err := os.Mkdir(home, 0o700); err != nil {
		t.Fatal(err)
	}
	previous := Anchor
	Anchor = func(string) (string, bool, error) { return home, true, nil }
	t.Cleanup(func() { Anchor = previous })
	testenv.SetHome(t, home)
	outside = filepath.Join(base, "system", "protected.conf")
	if err := os.MkdirAll(filepath.Dir(outside), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(outside, []byte("system secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return home, outside
}

func symlinkOrSkip(t *testing.T, oldname, newname string) {
	t.Helper()
	if err := os.Symlink(oldname, newname); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlinks need a privilege this account lacks: %v", err)
		}
		t.Fatal(err)
	}
}

func assertUnchanged(t *testing.T, outside string) {
	t.Helper()
	data, err := os.ReadFile(outside)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "system secret\n" {
		t.Fatalf("file outside the home was changed: %q", data)
	}
}

func TestPrivilegedAccessRefusesALinkedFile(t *testing.T) {
	home, outside := privilegedHome(t)
	settings := filepath.Join(home, ".codex", "config.toml")
	if err := os.MkdirAll(filepath.Dir(settings), 0o700); err != nil {
		t.Fatal(err)
	}
	symlinkOrSkip(t, outside, settings)

	if data, err := ReadFile(settings); err == nil {
		t.Fatalf("read through a link out of the home: %q", data)
	}
	if err := WriteFile(settings, []byte("payload"), 0o600); err == nil {
		t.Fatal("wrote through a link out of the home")
	}
	assertUnchanged(t, outside)
}

func TestPrivilegedAccessRefusesALinkedDirectory(t *testing.T) {
	home, outside := privilegedHome(t)
	symlinkOrSkip(t, filepath.Dir(outside), filepath.Join(home, ".codex"))

	if err := WriteFile(filepath.Join(home, ".codex", "protected.conf"), []byte("payload"), 0o600); err == nil {
		t.Fatal("wrote through a linked directory out of the home")
	}
	if err := MkdirAll(filepath.Join(home, ".codex", "sub"), 0o755); err == nil {
		t.Fatal("created a directory through a linked directory out of the home")
	}
	assertUnchanged(t, outside)
	if _, err := os.Stat(filepath.Join(filepath.Dir(outside), "sub")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("directory created outside the home: %v", err)
	}
}

// A backup name the user created in advance, as a link to a system file, must not be written
// through.
func TestPrivilegedCreateExclusiveRefusesAPlantedBackupName(t *testing.T) {
	home, outside := privilegedHome(t)
	backup := filepath.Join(home, "config.toml.beacon.20260101T000000Z.bak")
	symlinkOrSkip(t, outside, backup)
	if err := CreateExclusive(backup, []byte("payload"), 0o600); err == nil {
		t.Fatal("created a backup over a planted link")
	}
	assertUnchanged(t, outside)
}

func TestPrivilegedAccessRefusesAHardLink(t *testing.T) {
	testenv.RequirePOSIXFileModes(t)
	home, outside := privilegedHome(t)
	settings := filepath.Join(home, "settings.json")
	if err := os.Link(outside, settings); err != nil {
		t.Fatal(err)
	}
	if data, err := ReadFile(settings); err == nil {
		t.Fatalf("read a file hard-linked to one outside the home: %q", data)
	}
	if err := WriteFile(settings, []byte("payload"), 0o600); err == nil {
		t.Fatal("wrote a file hard-linked to one outside the home")
	}
	assertUnchanged(t, outside)
}

func TestPrivilegedAccessRefusesAPathOutsideTheHome(t *testing.T) {
	_, outside := privilegedHome(t)
	if err := WriteFile(outside, []byte("payload"), 0o600); !errors.Is(err, ErrOutsideHome) {
		t.Fatalf("WriteFile outside the home = %v, want ErrOutsideHome", err)
	}
	if _, err := ReadFile(outside); !errors.Is(err, ErrOutsideHome) {
		t.Fatalf("ReadFile outside the home = %v, want ErrOutsideHome", err)
	}
	assertUnchanged(t, outside)
}

func TestPrivilegedAccessWorksInsideTheHome(t *testing.T) {
	home, _ := privilegedHome(t)
	dir := filepath.Join(home, ".claude")
	if err := MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "settings.json")
	if _, err := ReadFile(path); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("ReadFile of a missing file = %v, want not exist", err)
	}
	if err := WriteFile(path, []byte("a longer first version"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteFile(path, []byte("second"), 0o600); err != nil {
		t.Fatal(err)
	}
	data, err := ReadFile(path)
	if err != nil || string(data) != "second" {
		t.Fatalf("ReadFile = %q, %v; want the second write whole", data, err)
	}
	if err := CreateExclusive(path, []byte("x"), 0o600); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("CreateExclusive over an existing file = %v, want ErrExist", err)
	}
	// A relative link that stays inside the home, as a dotfiles manager makes, still works.
	if err := os.WriteFile(filepath.Join(home, "dotfiles.json"), []byte("dotfiles"), 0o600); err != nil {
		t.Fatal(err)
	}
	linked := filepath.Join(dir, "linked.json")
	symlinkOrSkip(t, filepath.Join("..", "dotfiles.json"), linked)
	if data, err := ReadFile(linked); err != nil || string(data) != "dotfiles" {
		t.Fatalf("ReadFile through an in-home link = %q, %v", data, err)
	}
	if err := Remove(linked); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(home, "dotfiles.json")); err != nil {
		t.Fatalf("Remove of a link removed its target: %v", err)
	}
}

func TestUnprivilegedAccessIsThePlainCall(t *testing.T) {
	previous := Anchor
	Anchor = func(string) (string, bool, error) { return "", false, nil }
	t.Cleanup(func() { Anchor = previous })
	_, outside := func() (string, string) {
		base := t.TempDir()
		p := filepath.Join(base, "elsewhere.conf")
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		return base, p
	}()
	if err := WriteFile(outside, []byte("y"), 0o600); err != nil {
		t.Fatalf("an unprivileged write of the account's own file outside the home failed: %v", err)
	}
}

// An absolute link whose target is in the home (a dotfiles checkout) is followed as a relative one
// would be, a linked directory on the way included; one whose target is outside is still refused.
// Remove and CreateExclusive act on an absolute in-home link itself: the file it names is neither
// deleted nor created.
func TestPrivilegedRemoveAndCreateExclusiveDoNotFollowAbsoluteInHomeLinks(t *testing.T) {
	home, _ := privilegedHome(t)
	dotfiles := filepath.Join(home, "dotfiles")
	if err := os.MkdirAll(dotfiles, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dotfiles, "settings.json")
	if err := os.WriteFile(target, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	backup := filepath.Join(home, "settings.json.beacon.1.bak")
	symlinkOrSkip(t, target, backup)
	if err := CreateExclusive(backup, []byte("x"), 0o600); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("CreateExclusive over an absolute in-home link = %v, want fs.ErrExist", err)
	}
	missing := filepath.Join(home, "created.bak")
	symlinkOrSkip(t, filepath.Join(dotfiles, "absent.json"), missing)
	if err := CreateExclusive(missing, []byte("x"), 0o600); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("CreateExclusive over a dangling absolute in-home link = %v, want fs.ErrExist", err)
	}
	if _, err := os.Lstat(filepath.Join(dotfiles, "absent.json")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("CreateExclusive created the link's target: %v", err)
	}
	if err := Remove(backup); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if _, err := os.Lstat(backup); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("link still present: %v", err)
	}
	if got, err := os.ReadFile(target); err != nil || string(got) != "{}" {
		t.Fatalf("Remove touched the link's target: %q, %v", got, err)
	}
	// A link inside a directory reached through an absolute in-home link is still removed itself.
	dirLink := filepath.Join(home, ".claude")
	symlinkOrSkip(t, dotfiles, dirLink)
	nested := filepath.Join(dotfiles, "nested.bak")
	symlinkOrSkip(t, target, nested)
	if err := Remove(filepath.Join(dirLink, "nested.bak")); err != nil {
		t.Fatalf("Remove under a directory link: %v", err)
	}
	if _, err := os.Lstat(nested); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("nested link still present: %v", err)
	}
	if _, err := os.Stat(target); err != nil {
		t.Fatalf("nested Remove touched the target: %v", err)
	}
}

func TestPrivilegedAccessFollowsAbsoluteLinksInsideTheHome(t *testing.T) {
	home, outside := privilegedHome(t)
	dotfiles := filepath.Join(home, "dotfiles")
	if err := os.MkdirAll(filepath.Join(dotfiles, "claude"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dotfiles, "settings.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(home, "settings.json")
	symlinkOrSkip(t, filepath.Join(dotfiles, "settings.json"), link)
	if err := WriteFile(link, []byte(`{"a":1}`), 0o600); err != nil {
		t.Fatalf("write through an absolute in-home link: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(dotfiles, "settings.json")); err != nil || string(got) != `{"a":1}` {
		t.Fatalf("target = %q, %v", got, err)
	}
	dirLink := filepath.Join(home, ".claude")
	symlinkOrSkip(t, filepath.Join(dotfiles, "claude"), dirLink)
	if err := WriteFile(filepath.Join(dirLink, "config.json"), []byte("x"), 0o600); err != nil {
		t.Fatalf("write under an absolute in-home directory link: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dotfiles, "claude", "config.json")); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(home, "escape.json")
	symlinkOrSkip(t, outside, out)
	if err := WriteFile(out, []byte("pwned"), 0o600); err == nil {
		t.Fatal("wrote through an absolute link out of the home")
	}
	if got, _ := os.ReadFile(outside); string(got) != "system secret\n" {
		t.Fatalf("outside file changed: %q", got)
	}
}

// ReadFileLimit bounds what it reads, privileged or not, so a file replaced by a larger one after
// a caller's own size check is refused rather than read whole.
func TestReadFileLimitRefusesALongerFile(t *testing.T) {
	for name, privileged := range map[string]bool{"privileged": true, "unprivileged": false} {
		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			if privileged {
				home, _ = privilegedHome(t)
			}
			path := filepath.Join(home, "hooks.json")
			if err := os.WriteFile(path, []byte("0123456789"), 0o600); err != nil {
				t.Fatal(err)
			}
			if data, err := ReadFileLimit(path, 10); err != nil || string(data) != "0123456789" {
				t.Fatalf("at the limit: %q, %v", data, err)
			}
			if _, err := ReadFileLimit(path, 9); !errors.Is(err, ErrTooLarge) {
				t.Fatalf("past the limit: %v, want ErrTooLarge", err)
			}
		})
	}
}

func TestCheckWritableConfinesPrivilegedChecks(t *testing.T) {
	home, outside := privilegedHome(t)
	regular := filepath.Join(home, ".zshrc")
	if err := os.WriteFile(regular, []byte("export A=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CheckWritable(regular); err != nil {
		t.Fatalf("CheckWritable on regular in-home file: %v", err)
	}
	escape := filepath.Join(home, ".escape")
	symlinkOrSkip(t, outside, escape)
	if err := CheckWritable(escape); err == nil {
		t.Fatal("CheckWritable followed symlink outside privileged home")
	}
	dangling := filepath.Join(home, ".dangling")
	symlinkOrSkip(t, filepath.Join(home, "does-not-exist"), dangling)
	if err := CheckWritable(dangling); err == nil {
		t.Fatal("CheckWritable accepted dangling symlink")
	}
	missing := filepath.Join(home, ".new_profile")
	if err := CheckWritable(missing); err != nil {
		t.Fatalf("CheckWritable on nonexistent in-home file: %v", err)
	}
}
