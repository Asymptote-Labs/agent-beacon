package antigravitysession

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadTranscriptContinuesAfterOversizedLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), transcriptName)
	data := `{"type":"USER_INPUT","content":"before"}` + "\n" +
		`{"type":"USER_INPUT","content":"` + strings.Repeat("x", maxLineBytes+1) + `"}` + "\n" +
		`{"type":"USER_INPUT","content":"after"}` + "\n"
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}

	steps, lines, malformed, err := readTranscript(path, false)
	if err != nil {
		t.Fatalf("readTranscript() error = %v", err)
	}
	if lines != 3 || malformed != 1 {
		t.Fatalf("lines = %d, malformed = %d, want 3 and 1", lines, malformed)
	}
	if len(steps) != 2 || steps[0].Line != 1 || steps[1].Line != 3 {
		t.Fatalf("steps = %+v, want lines 1 and 3", steps)
	}
}

func TestReadTranscriptOversizedLineBoundary(t *testing.T) {
	path := filepath.Join(t.TempDir(), transcriptName)
	pad := func(n int) string {
		prefix, suffix := `{"type":"USER_INPUT","content":"`, `"}`
		return prefix + strings.Repeat("x", n-len(prefix)-len(suffix)) + suffix
	}
	// maxLineBytes bounds the line without its newline: a line of exactly the limit is read.
	data := pad(maxLineBytes) + "\n" + pad(maxLineBytes+1) + "\n"
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}

	steps, lines, malformed, err := readTranscript(path, false)
	if err != nil {
		t.Fatalf("readTranscript() error = %v", err)
	}
	if lines != 2 || malformed != 1 || len(steps) != 1 || steps[0].Line != 1 {
		t.Fatalf("lines = %d, malformed = %d, steps = %d, want 2, 1 and the first line", lines, malformed, len(steps))
	}
}
