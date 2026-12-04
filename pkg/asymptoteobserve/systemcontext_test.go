package asymptoteobserve

import (
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestSplitContextReadsBackAsTheText(t *testing.T) {
	for _, text := range []string{"one line", "a\n\nb\n", "aaaa\nbbbb\n\ncc"} {
		if got := strings.Join(splitContext(text, 10), "\n"); got != text {
			t.Errorf("splitContext(%q) reads back as %q", text, got)
		}
	}
	// A line over the limit is cut at character boundaries into overlapping pieces, so every span of
	// it up to the overlap (4 bytes at a limit of 10) is whole in one piece.
	for _, text := range []string{"abcdefghijklmnopqrstuvwxyz0123456789", "short\n" + strings.Repeat("aé", 12) + "\nend", strings.Repeat("x", 25) + "\n\nyy"} {
		parts := splitContext(text, 10)
		for _, part := range parts {
			if len(part) > 10 || !utf8.ValidString(part) {
				t.Fatalf("splitContext(%q) part %q: over the limit or not UTF-8", text, part)
			}
		}
		for _, line := range strings.Split(text, "\n") {
			for i := 0; i+4 <= len(line); i++ {
				span := line[i : i+4]
				if utf8.ValidString(span) && !slices.ContainsFunc(parts, func(p string) bool { return strings.Contains(p, span) }) {
					t.Errorf("splitContext(%q) = %q: no part holds %q", text, parts, span)
				}
			}
		}
	}
}
