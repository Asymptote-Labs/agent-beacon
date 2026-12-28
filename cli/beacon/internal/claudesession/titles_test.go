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
		if got := ReadTitles(SessionRef{Path: path}).Custom; got != tc.want {
			t.Errorf("%s: custom title %q, want %q", tc.name, got, tc.want)
		}
	}
}

func writeTranscript(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "s.jsonl")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// A transcript of at most both windows is read whole, so a title across their midpoint is read.
func TestReadTitlesReadsASmallTranscriptWhole(t *testing.T) {
	const title = `{"type":"custom-title","customTitle":"Middle","sessionId":"s"}` + "\r\n"
	before := strings.Repeat("a", titleWindowBytes-10) + "\n"
	after := strings.Repeat("b", 2*titleWindowBytes-len(before)-len(title)-1) + "\n"
	content := before + title + after
	if len(content) != 2*titleWindowBytes {
		t.Fatalf("transcript is %d bytes, want %d", len(content), 2*titleWindowBytes)
	}
	if got := ReadTitles(SessionRef{Path: writeTranscript(t, content)}).Custom; got != "Middle" {
		t.Fatalf("custom title %q, want Middle", got)
	}
}

// When the start and the end each hold a title of a kind, the end's is the current one; a title
// the start's window cuts off is not read.
func TestReadTitlesPrefersTheEnd(t *testing.T) {
	filler := strings.Repeat(strings.Repeat("x", 4095)+"\n", 40)
	content := `{"type":"custom-title","customTitle":"First name","sessionId":"s"}` + "\n" +
		`{"type":"ai-title","aiTitle":"Generated","sessionId":"s"}` + "\n" + filler +
		`{"type":"custom-title","customTitle":"Second name","sessionId":"s"}` + "\n"
	got := ReadTitles(SessionRef{Path: writeTranscript(t, content)})
	if got.Custom != "Second name" || got.AI != "Generated" {
		t.Fatalf("titles = %+v, want the end's custom title and the start's AI title", got)
	}

	cut := strings.Repeat("x", titleWindowBytes-30) + "\n" +
		`{"type":"ai-title","aiTitle":"Cut off","sessionId":"s"}` + "\n" + filler
	if got := ReadTitles(SessionRef{Path: writeTranscript(t, cut)}); got.AI != "" {
		t.Fatalf("read a title the start's window cuts: %+v", got)
	}
}
