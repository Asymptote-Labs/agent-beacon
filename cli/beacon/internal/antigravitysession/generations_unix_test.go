//go:build !windows

package antigravitysession

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionfs"
)

// A system backfill reads each conversation's database through a snapshot. Every conversation has
// its own, so each copy is removed once it is read instead of all of them staying on disk until
// the runtime's sweep ends.
func TestConfinedSweepRemovesEachConversationSnapshotOnceRead(t *testing.T) {
	root := t.TempDir()
	f := fixture{
		brainDir:  filepath.Join(root, "antigravity-cli", "brain"),
		statePath: filepath.Join(t.TempDir(), "antigravity.json"),
		logPath:   filepath.Join(t.TempDir(), "runtime.jsonl"),
	}
	ids := []string{fixtureConversation, "22222222-2222-4333-8444-555555555555"}
	for _, id := range ids {
		f.writeConversation(t, id, fullTranscriptName, fixtureSteps)
		f.writeGenerations(t, id,
			generationRow(0, "gemini-3.6-flash", ""),
			generationRow(2, "gemini-3.6-flash", ""),
			generationRow(5, "gemini-3.8-flash", ""),
		)
	}
	scratch := filepath.Join(t.TempDir(), "backfill-snapshots")
	confined, err := sessionfs.Confine(root, os.Getuid(), sessionfs.Options{ScratchDir: scratch})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(confined.Release)

	got := collectLog(t, f)
	if len(got) != 2*len(fixtureEvents) {
		t.Fatalf("wrote %d events, want %d", len(got), 2*len(fixtureEvents))
	}
	for _, ev := range byAction(mappedOf(got), "token.usage") {
		if ev.Model == "" {
			t.Fatal("a token.usage read through a snapshot has no model")
		}
	}
	if left, _ := filepath.Glob(filepath.Join(scratch, "*", "db-*")); len(left) != 0 {
		t.Fatalf("conversation snapshots left after the sweep: %v", left)
	}
}
