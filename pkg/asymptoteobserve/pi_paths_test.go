package asymptoteobserve

import "testing"

func TestFileURLPathRejectsNonFileSchemes(t *testing.T) {
	if got := FileURLPath("file:///etc/hosts", "linux"); got != "/etc/hosts" {
		t.Fatalf("FileURLPath(file:///etc/hosts) = %q, want /etc/hosts", got)
	}
	for _, input := range []string{
		"https:///etc/passwd",
		"http://example.com/etc/passwd",
		"https://server/share/a.go",
		"/etc/passwd",
	} {
		if got := FileURLPath(input, "linux"); got != "" {
			t.Fatalf("FileURLPath(%q, linux) = %q, want empty", input, got)
		}
		if got := FileURLPath(input, "windows"); got != "" {
			t.Fatalf("FileURLPath(%q, windows) = %q, want empty", input, got)
		}
	}
}
