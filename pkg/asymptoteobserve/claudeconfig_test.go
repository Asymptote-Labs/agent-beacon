package asymptoteobserve

import (
	"os"
	"path/filepath"
	"testing"
)

func TestClaudeTranscriptInStore(t *testing.T) {
	home := t.TempDir()
	projects := filepath.Join(home, ".claude", "projects")
	if err := os.MkdirAll(filepath.Join(projects, "-work-repo"), 0o700); err != nil {
		t.Fatal(err)
	}
	if !ClaudeTranscriptInStore(projects, filepath.Join(projects, "-work-repo", "s.jsonl")) {
		t.Fatal("a transcript in the projects directory reads as outside it")
	}
	if ClaudeTranscriptInStore(projects, filepath.Join(home, "shared", "s.jsonl")) {
		t.Fatal("a transcript beside an imported file reads as in the store")
	}
	if ClaudeTranscriptInStore("", filepath.Join(projects, "-work-repo", "s.jsonl")) {
		t.Fatal("no store holds every transcript")
	}

	// The same files named through a link: ~/.claude-link -> ~/.claude.
	link := filepath.Join(home, ".claude-link")
	if err := os.Symlink(filepath.Join(home, ".claude"), link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if !ClaudeTranscriptInStore(projects, filepath.Join(link, "projects", "-work-repo", "s.jsonl")) {
		t.Fatal("a store transcript named through a link reads as outside the store")
	}
	if !ClaudeTranscriptInStore(filepath.Join(link, "projects"), filepath.Join(projects, "-work-repo", "s.jsonl")) {
		t.Fatal("a store named through a link does not hold its own transcripts")
	}
}
