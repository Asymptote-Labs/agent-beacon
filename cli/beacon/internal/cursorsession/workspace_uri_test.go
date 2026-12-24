package cursorsession

import (
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Cursor stores a composer workspace as a file URI. The path has to be the one
// the URI names: a Windows drive letter without the URI's leading slash, and a
// UNC share with its host kept.
func TestNormalizeDirectoryCandidateReadsFileURIs(t *testing.T) {
	dir := t.TempDir()
	uri := "file://" + filepath.ToSlash(dir)
	if got := normalizeDirectoryCandidate(uri); got != dir {
		t.Fatalf("normalizeDirectoryCandidate(%q) = %q, want %q", uri, got, dir)
	}

	localhost := "file://localhost" + filepath.ToSlash(dir)
	if got := normalizeDirectoryCandidate(localhost); got != dir {
		t.Fatalf("normalizeDirectoryCandidate(%q) = %q, want %q", localhost, got, dir)
	}

	got := normalizeDirectoryCandidate("file:///C:/Users/dev/proj")
	if strings.HasPrefix(filepath.ToSlash(got), "/C:") {
		t.Fatalf("Windows file URI kept the slash before the drive letter: %q", got)
	}
	if runtime.GOOS == "windows" {
		want := filepath.FromSlash("C:/Users/dev/proj")
		if got != want {
			t.Fatalf("Windows file URI = %q, want %q", got, want)
		}
	}

	got = normalizeDirectoryCandidate("file://server/share/proj")
	want := filepath.FromSlash("//server/share/proj")
	if got != want {
		t.Fatalf("UNC file URI = %q, want %q", got, want)
	}
}
