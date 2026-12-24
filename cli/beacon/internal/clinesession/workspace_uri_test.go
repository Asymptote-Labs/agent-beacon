package clinesession

import (
	"path/filepath"
	"strings"
	"testing"
)

// Cline can store a workspace as a file URI. The directory has to be the path
// the URI names: a Windows drive letter without the URI's leading slash, a
// decoded space, and a UNC share with its host kept.
func TestNormalizeDirectoryReadsFileURIs(t *testing.T) {
	if got, want := normalizeDirectory("file:///tmp/My%20Project"), filepath.FromSlash("/tmp/My Project"); got != want {
		t.Fatalf("percent-encoded file URI = %q, want %q", got, want)
	}
	if got, want := normalizeDirectory("file://localhost/tmp/proj"), filepath.FromSlash("/tmp/proj"); got != want {
		t.Fatalf("localhost file URI = %q, want %q", got, want)
	}

	got := normalizeDirectory("file:///C:/Users/dev/proj")
	if strings.HasPrefix(filepath.ToSlash(got), "/C:") {
		t.Fatalf("Windows file URI kept the slash before the drive letter: %q", got)
	}
	if got != "C:/Users/dev/proj" && got != `C:\Users\dev\proj` {
		t.Fatalf("Windows file URI = %q, want C:/Users/dev/proj", got)
	}

	got = normalizeDirectory("file://server/share/proj")
	want := filepath.FromSlash("//server/share/proj")
	if got != want && got != "//server/share/proj" {
		t.Fatalf("UNC file URI = %q, want %q", got, want)
	}
}
