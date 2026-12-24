package cursorsession

import (
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// fileURIForPath builds a file URI for an absolute path. On Windows a path
// starts with a drive letter, so the URI needs the third slash: file://D:/a
// would otherwise name a host D:.
func fileURIForPath(path string) string {
	slash := filepath.ToSlash(path)
	if strings.HasPrefix(slash, "/") {
		return "file://" + slash
	}
	return "file:///" + slash
}

func localhostFileURI(path string) string {
	slash := filepath.ToSlash(path)
	if !strings.HasPrefix(slash, "/") {
		slash = "/" + slash
	}
	return "file://localhost" + slash
}

// Cursor stores a composer workspace as a file URI. The path has to be the one
// the URI names: a Windows drive letter without the URI's leading slash, and a
// UNC share with its host kept.
func TestNormalizeDirectoryCandidateReadsFileURIs(t *testing.T) {
	dir := t.TempDir()
	uri := fileURIForPath(dir)
	if got := normalizeDirectoryCandidate(uri); got != dir {
		t.Fatalf("normalizeDirectoryCandidate(%q) = %q, want %q", uri, got, dir)
	}

	localhost := localhostFileURI(dir)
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

	// file://C:/proj is the same drive path with the host slot holding the drive.
	got = normalizeDirectoryCandidate("file://C:/Users/dev/proj")
	if runtime.GOOS == "windows" {
		want := filepath.FromSlash("C:/Users/dev/proj")
		if got != want {
			t.Fatalf("drive-letter host URI = %q, want %q", got, want)
		}
	} else if strings.HasPrefix(filepath.ToSlash(got), "//C:") {
		t.Fatalf("drive-letter host URI was read as a UNC share: %q", got)
	}

	got = normalizeDirectoryCandidate("file://server/share/proj")
	want := filepath.FromSlash("//server/share/proj")
	if got != want {
		t.Fatalf("UNC file URI = %q, want %q", got, want)
	}
}
