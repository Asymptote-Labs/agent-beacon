package claudesession

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionsync"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/activesession"
)

// defaultClaudeHome points the default store at a fresh home: Claude Code's config directory and
// Beacon's active-session record under it. It returns the projects directory and the record.
func defaultClaudeHome(t *testing.T) (home, projects, record string) {
	t.Helper()
	home = t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	record = filepath.Join(home, ".beacon", "endpoint", activesession.FileName)
	t.Setenv(activesession.PathEnv, record)
	return home, filepath.Join(home, ".claude", "projects"), record
}

func promptTexts(events []schema.Event) map[string][]string {
	out := map[string][]string{}
	for _, ev := range events {
		if ev.Event.Action == "prompt.submitted" && ev.Prompt != nil {
			out[ev.Prompt.Text] = append(out[ev.Prompt.Text], ev.Session.ID)
		}
	}
	return out
}

// Claude Code resumed from a transcript outside its projects directory (`claude --resume <file>`)
// writes the new session's transcript beside that file. The hooks record it, and the sync reads it
// like a transcript of the store: the imported history the model was sent becomes events, once.
func TestSyncReadsATranscriptTheHooksRecordedOutsideTheProjectsDirectory(t *testing.T) {
	home, projects, record := defaultClaudeHome(t)
	inStore := filepath.Join(projects, "-tmp-repo", "sess-in.jsonl")
	writeFile(t, inStore, userLine("sess-in", "u0", "a prompt in the store")+"\n")
	resumed := filepath.Join(home, "shared", "sess-out.jsonl")
	writeFile(t, resumed, userLine("sess-out", "u1", "imported history")+"\n"+userLine("sess-out", "u2", "continue")+"\n")

	now := time.Now()
	for _, path := range []string{resumed, inStore} {
		// The store's own transcript is never recorded by the hooks; recorded anyway, the sync
		// still reads it once, by its walk of the store.
		if err := activesession.RecordTranscript(record, Harness, path, now); err != nil {
			t.Fatal(err)
		}
	}

	state := filepath.Join(t.TempDir(), "claude.json")
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	sync := func() Summary {
		t.Helper()
		summary, err := CollectOnce(CollectOptions{Options: sessionsync.Options{StatePath: state, LogPath: logPath, Write: true, UserMode: true}})
		if err != nil {
			t.Fatalf("CollectOnce: %v", err)
		}
		return summary
	}

	if got := sync(); got.Sessions != 2 {
		t.Fatalf("sync listed %d sessions, want the store's one and the recorded one", got.Sessions)
	}
	prompts := promptTexts(readLog(t, logPath))
	for text, session := range map[string]string{"imported history": "sess-out", "continue": "sess-out", "a prompt in the store": "sess-in"} {
		if got := prompts[text]; len(got) != 1 || got[0] != session {
			t.Fatalf("prompt %q recorded in sessions %v, want once in %s", text, got, session)
		}
	}

	// The recorded transcript keeps a cursor like any other: an unchanged file emits nothing, and
	// a line appended later is the only thing the next sweep reads.
	if got := sync(); got.EventsEmitted != 0 {
		t.Fatalf("a second sweep over unchanged transcripts emitted %d events", got.EventsEmitted)
	}
	f, err := os.OpenFile(resumed, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(userLine("sess-out", "u3", "one more") + "\n"); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	sync()
	prompts = promptTexts(readLog(t, logPath))
	if len(prompts["one more"]) != 1 || len(prompts["imported history"]) != 1 {
		t.Fatalf("after an appended line, prompts = %v, want each once", prompts)
	}
}

// A store named outright (--projects-dir) is that directory alone: the record describes the
// default store, the one the hooks report on.
func TestAnExplicitProjectsDirectoryReadsNoRecord(t *testing.T) {
	home, projects, record := defaultClaudeHome(t)
	writeFile(t, filepath.Join(projects, "-tmp-repo", "sess-in.jsonl"), userLine("sess-in", "u0", "in store")+"\n")
	resumed := filepath.Join(home, "shared", "sess-out.jsonl")
	writeFile(t, resumed, userLine("sess-out", "u1", "imported history")+"\n")
	if err := activesession.RecordTranscript(record, Harness, resumed, time.Now()); err != nil {
		t.Fatal(err)
	}
	store, err := NewStore(projects)
	if err != nil {
		t.Fatal(err)
	}
	refs, err := store.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(refs) != 1 || refs[0].ID != "sess-in" {
		t.Fatalf("explicit store listed %+v, want only sess-in", refs)
	}
}
