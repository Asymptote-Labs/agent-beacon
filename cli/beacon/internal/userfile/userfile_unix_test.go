//go:build !windows

package userfile

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAnchorIsWhereAnotherAccountsControlStarts(t *testing.T) {
	base := t.TempDir()
	home := filepath.Join(base, "alice")
	if err := os.MkdirAll(filepath.Join(home, ".codex"), 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(home, ".codex", "config.toml")
	if os.Geteuid() != 0 {
		if _, ok, _ := anchorFor(path); ok {
			t.Fatal("an unprivileged process confined its own files")
		}
		t.Skip("the rest needs root")
	}
	if _, ok, err := anchorFor(path); ok || err != nil {
		t.Fatalf("root confined a path only root controls: ok=%v err=%v", ok, err)
	}
	if err := os.Chown(home, 12345, 12345); err != nil {
		t.Fatal(err)
	}
	anchor, ok, err := anchorFor(path)
	if err != nil || !ok || anchor != home {
		t.Fatalf("anchorFor = %q, %v, %v; want %q", anchor, ok, err, home)
	}
	// A link another account owns, on the way down, is refused outright.
	link := filepath.Join(base, "link")
	if err := os.Symlink(home, link); err != nil {
		t.Fatal(err)
	}
	if err := os.Lchown(link, 12345, 12345); err != nil {
		t.Fatal(err)
	}
	if _, _, err := anchorFor(filepath.Join(link, ".codex", "config.toml")); err == nil {
		t.Fatal("anchorFor went through a link another account owns")
	}
	// A link root made into that account's directory anchors there.
	rootLink := filepath.Join(base, "rootlink")
	if err := os.Symlink(home, rootLink); err != nil {
		t.Fatal(err)
	}
	anchor, ok, err = anchorFor(filepath.Join(rootLink, ".codex", "config.toml"))
	if err != nil || !ok || anchor != rootLink {
		t.Fatalf("anchorFor through root's link = %q, %v, %v; want %q", anchor, ok, err, rootLink)
	}
}

// As root for real: a home another account owns, with its config linked to a root-only file.
func TestRootDoesNotWriteThroughAnotherAccountsLink(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	base := t.TempDir()
	home := filepath.Join(base, "alice")
	if err := os.MkdirAll(filepath.Join(home, ".codex"), 0o700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(base, "shadow")
	if err := os.WriteFile(outside, []byte("root only\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(home, ".codex", "config.toml")
	if err := os.Symlink(filepath.Join("..", "..", "shadow"), config); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{home, filepath.Join(home, ".codex")} {
		if err := os.Chown(p, 12345, 12345); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Lchown(config, 12345, 12345); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFile(config); err == nil {
		t.Fatal("root read a root-only file through another account's link")
	}
	if err := WriteFile(config, []byte("payload"), 0o600); err == nil {
		t.Fatal("root wrote through another account's link")
	}
	if data, _ := os.ReadFile(outside); string(data) != "root only\n" {
		t.Fatalf("root-only file changed: %q", data)
	}
	// A file of that account's own, not linked, is still written.
	own := filepath.Join(home, ".codex", "other.toml")
	if err := os.WriteFile(own, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(own, 12345, 12345); err != nil {
		t.Fatal(err)
	}
	if err := WriteFile(own, []byte("y"), 0o600); err != nil {
		t.Fatalf("root could not write the account's own file: %v", err)
	}
}
