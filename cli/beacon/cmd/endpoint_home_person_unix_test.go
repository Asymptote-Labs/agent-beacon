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
// runs as them: Codex's config, its hooks and backups, and every directory root made on the way to
// them, Copilot CLI's settings among them. Nothing else changes hands: a link to a root file, a
// root file Beacon does not write, a runtime config an administrator pinned as root, the home.
func TestHandBackGivesBackWhatAnEarlierInstallLeftRoots(t *testing.T) {
	home, nobody := nobodysHome(t)
	t.Setenv("CODEX_HOME", "")
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	t.Setenv("COPILOT_HOME", "")
	t.Setenv("GEMINI_CLI_HOME", "")
	t.Setenv("XDG_CONFIG_HOME", "")
	codex := filepath.Join(home, ".codex")
	copilot := filepath.Join(home, ".copilot")
	amp := filepath.Join(home, ".config", "amp", "plugins")
	gemini := filepath.Join(home, ".gemini")
	for _, dir := range []string{codex, copilot, amp, gemini} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	left := map[string]string{
		filepath.Join(codex, "config.toml"):                             "[otel.exporter.otlp-grpc]\nendpoint = \"http://127.0.0.1:4317\"\n",
		filepath.Join(codex, "hooks.json"):                              `{"hooks":{"SessionStart":[{"command":"/opt/beacon/bin/beacon-hooks --platform codex"}]}}`,
		filepath.Join(codex, "config.toml.beacon.20261212T132850Z.bak"): "x",
		filepath.Join(copilot, "settings.json"):                         `{"telemetry":{"captureContent":true}}`,
		filepath.Join(amp, "beacon.ts"):                                 "// beacon-managed-amp-plugin:v1\n",
	}
	for path, data := range left {
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// ~/.gemini/settings.json is root's because an administrator pinned it, and it holds nothing of
	// Beacon's: it and its directory stay root's.
	pinned := filepath.Join(gemini, "settings.json")
	if err := os.WriteFile(pinned, []byte(`{"general":{"disableAutoUpdate":true}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	// ~/.claude/settings.json is a link (root's, as a planted one could be) to a root-only file that
	// names Beacon: nothing is read through the link, so neither it nor ~/.claude changes hands.
	claude := filepath.Join(home, ".claude")
	if err := os.Mkdir(claude, 0o755); err != nil {
		t.Fatal(err)
	}
	secret := filepath.Join(filepath.Dir(home), "secret")
	if err := os.WriteFile(secret, []byte("beacon 127.0.0.1:4317"), 0o600); err != nil {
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
	want := []string{codex, copilot, amp, filepath.Dir(amp), filepath.Join(home, ".config")}
	for path := range left {
		want = append(want, path)
	}
	for _, path := range want {
		if got := ownerUID(t, path); int(got) != uid {
			t.Errorf("%s is still owned by %d", path, got)
		}
		if !slices.Contains(given, path) {
			t.Errorf("%s not reported as given back: %v", path, given)
		}
	}
	for _, path := range []string{secret, unrelated, claude, filepath.Join(claude, "settings.json"), gemini, pinned} {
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
