package openclawsession

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestNormalizeTitleKeepsMultiByteCharactersWhole(t *testing.T) {
	cases := []struct {
		name, in, want string
	}{
		{"cjk cut mid-character", strings.Repeat("日", 40), strings.Repeat("日", 33)},
		{"emoji cut mid-character", strings.Repeat("a", 98) + "😀tail", strings.Repeat("a", 98)},
		{"reply marker stripped then cut", "[[reply_to_current]] " + strings.Repeat("日", 40), strings.Repeat("日", 33)},
		{"ascii over limit", strings.Repeat("a", 120), strings.Repeat("a", 100)},
		{"ascii under limit", "short title", "short title"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := normalizeTitle(tc.in)
			if !utf8.ValidString(got) {
				t.Fatalf("normalizeTitle(%q) = %q is not valid UTF-8", tc.in, got)
			}
			if got != tc.want {
				t.Fatalf("normalizeTitle(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}
