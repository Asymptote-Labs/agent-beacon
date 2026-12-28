package factorysession

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// List reads each session's first line for its title and working directory. The
// rest of the collector skips a line over MaxLineBytes, so the header read has
// to stop at the same limit instead of holding the whole line.
func TestReadHeaderIgnoresAFirstLineOverTheLimit(t *testing.T) {
	root := t.TempDir()
	project := filepath.Join(root, "-repo")
	if err := os.MkdirAll(project, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(project, "session-1.jsonl")
	title := strings.Repeat("a", MaxLineBytes)
	line := `{"type":"session_start","id":"session-1","title":"` + title + `","cwd":"/from-header"}` + "\n"
	if err := os.WriteFile(path, []byte(line), 0o644); err != nil {
		t.Fatal(err)
	}

	header, err := ReadHeader(path)
	if err != nil {
		t.Fatal(err)
	}
	if header != nil {
		t.Fatalf("ReadHeader accepted a first line of %d bytes, over the %d-byte limit", len(line), MaxLineBytes)
	}

	store, err := NewStore(root)
	if err != nil {
		t.Fatal(err)
	}
	refs, err := store.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(refs) != 1 {
		t.Fatalf("listed %d sessions, want 1", len(refs))
	}
	if refs[0].Title != "" || refs[0].CWD != "/repo" {
		t.Fatalf("listed title %q cwd %q, want no title and the directory fallback /repo", refs[0].Title, refs[0].CWD)
	}
}
