package groksession

import (
	"os"
	"testing"
)

// TestMain points HOME at an empty directory. A sweep reads the agent-host directory as well as
// the sessions directory a test names, and its default lives in the home directory: without this,
// every test that sets only SessionsDir would also collect the developer's own Grok sessions.
func TestMain(m *testing.M) {
	home, err := os.MkdirTemp("", "groksession-home-")
	if err != nil {
		panic(err)
	}
	_ = os.Setenv("HOME", home)
	_ = os.Setenv("USERPROFILE", home)
	code := m.Run()
	_ = os.RemoveAll(home)
	os.Exit(code)
}
