package claudesession

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The tail is read from the first whole line in it: a title line that starts exactly where the
// tail does is read, and the end of a line that began before the tail is not.
func TestReadTitlesTailLineBoundaries(t *testing.T) {
	const title = `{"type":"custom-title","customTitle":"Exact","sessionId":"s"}` + "\n"
	before := strings.Repeat(strings.Repeat("x", 4095)+"\n", 20)
	// rest fills the tail after the title line exactly.
	rest := strings.Repeat("z", titleWindowBytes-len(title)-1) + "\n"
	for _, tc := range []struct {
		name, content, want string
	}{
		{"title starts the tail", before + title + rest, "Exact"},
		// One more byte at the end moves the tail's start one byte into the title line.
		{"title begins before the tail", before + title + rest + "\n", ""},
	} {
		path := filepath.Join(t.TempDir(), "s.jsonl")
		if err := os.WriteFile(path, []byte(tc.content), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := ReadTitles(path).Custom; got != tc.want {
			t.Errorf("%s: custom title %q, want %q", tc.name, got, tc.want)
		}
	}
}
