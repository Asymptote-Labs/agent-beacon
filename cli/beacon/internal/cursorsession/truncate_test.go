package cursorsession

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestTruncateLineKeepsMultiByteCharactersWhole(t *testing.T) {
	cases := []struct {
		name, in string
		limit    int
		want     string
	}{
		{"cjk cut mid-character", "日本語のタイトル", 4, "日"},
		{"cjk on boundary", "日本語のタイトル", 6, "日本"},
		{"emoji cut mid-character", "ab😀cd", 4, "ab"},
		{"ascii over limit", "abcdef", 3, "abc"},
		{"ascii under limit", "abc", 10, "abc"},
		{"newline folded then cut", "日\n本語", 5, "日 "},
		{"zero limit", "日本語", 0, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := truncateLine(tc.in, tc.limit)
			if !utf8.ValidString(got) {
				t.Fatalf("truncateLine(%q, %d) = %q is not valid UTF-8", tc.in, tc.limit, got)
			}
			if got != tc.want {
				t.Fatalf("truncateLine(%q, %d) = %q, want %q", tc.in, tc.limit, got, tc.want)
			}
		})
	}
	long := strings.Repeat("日", 60)
	if got := truncateLine(long, 100); !utf8.ValidString(got) || got != strings.Repeat("日", 33) {
		t.Fatalf("title-length cut = %q (valid=%v)", got, utf8.ValidString(got))
	}
}
