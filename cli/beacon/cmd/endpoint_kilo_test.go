package cmd

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/opencodesession"
)

// The cursor is what keeps a scheduled sweep from re-appending every Kilo Code session's whole
// history, so it has to land where the next sweep on this platform will look for it -- and it must
// be Kilo's own file, never OpenCode's, or a Kilo session is mistaken for an OpenCode one already
// collected.
func TestKiloStatePathFollowsThePlatformEndpointRoots(t *testing.T) {
	if got := opencodesession.KiloCursorFile.Resolve("/explicit/path.json", true); got != "/explicit/path.json" {
		t.Errorf("an explicit --state was overridden: %q", got)
	}
	if got := opencodesession.KiloCursorFile.Resolve("/explicit/path.json", false); got != "/explicit/path.json" {
		t.Errorf("an explicit --state was overridden in system mode: %q", got)
	}

	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	user := opencodesession.KiloCursorFile.Resolve("", true)
	if want := filepath.Join(home, ".beacon", "endpoint", "state", "kilo-sessions.json"); user != want {
		t.Errorf("user cursor = %q, want %q", user, want)
	}
	if user == opencodesession.CursorFile.Resolve("", true) {
		t.Errorf("kilo and opencode sweeps share one cursor at %q", user)
	}

	system := opencodesession.KiloCursorFile.Resolve("", false)
	if !filepath.IsAbs(system) {
		t.Errorf("system cursor = %q, which is not somewhere a sweep can reliably write", system)
	}
	if filepath.Base(system) != "kilo-sessions.json" {
		t.Errorf("system cursor = %q, want the kilo cursor file", system)
	}
	if strings.HasPrefix(system, home) {
		t.Errorf("a system sweep put its cursor in the operator's home: %q", system)
	}
	if system == user {
		t.Errorf("system and user sweeps share one cursor at %q", system)
	}
}
