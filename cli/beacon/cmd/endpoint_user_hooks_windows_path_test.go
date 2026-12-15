package cmd

import (
	"reflect"
	"testing"
)

// A Windows person's detection PATH is their own registry Path, expanded from their profile, then
// the usual per-user command directories; SYSTEM's PATH alone would miss Codex, Gemini CLI and
// Factory installed with npm or scoop.
func TestWindowsUserBinDirs(t *testing.T) {
	env := map[string]string{
		"USERPROFILE":  `C:\Users\alice`,
		"APPDATA":      `C:\Users\alice\AppData\Roaming`,
		"LOCALAPPDATA": `C:\Users\alice\AppData\Local`,
	}
	getenv := func(name string) string { return env[name] }
	got := windowsUserBinDirs(getenv, `%USERPROFILE%\.local\bin; ;%UNKNOWN%\x;C:\tools\bin;`)
	want := []string{
		`C:\Users\alice\.local\bin`,
		`%UNKNOWN%\x`,
		`C:\tools\bin`,
		`C:\Users\alice\AppData\Roaming\npm`,
		`C:\Users\alice\.local\bin`,
		`C:\Users\alice\scoop\shims`,
		`C:\Users\alice\AppData\Local\Microsoft\WinGet\Links`,
		`C:\Users\alice\AppData\Local\Programs`,
		`C:\Users\alice\.bun\bin`,
		`C:\Users\alice\.cargo\bin`,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("dirs =\n%q\nwant\n%q", got, want)
	}
	if got := windowsUserBinDirs(func(string) string { return "" }, ""); len(got) != 0 {
		t.Fatalf("with no profile and no registry Path: %q", got)
	}
}

func TestExpandPercentVariables(t *testing.T) {
	getenv := func(name string) string {
		if name == "A" {
			return "x"
		}
		return ""
	}
	for in, want := range map[string]string{
		"%A%\\b":  "x\\b",
		"%A%%A%":  "xx",
		"50%":     "50%",
		"%%":      "%%",
		"%B%\\c":  "%B%\\c",
		"a%A%b%c": "axb%c",
		"plain":   "plain",
	} {
		if got := expandPercentVariables(in, getenv); got != want {
			t.Errorf("expand(%q) = %q, want %q", in, got, want)
		}
	}
}
