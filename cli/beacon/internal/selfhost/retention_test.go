package selfhost

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

func logLine(t *testing.T, session string, i int) []byte {
	t.Helper()
	line, err := json.Marshal(event("laptop", "claude_code", session, "prompt.submitted", "prompt", time.Unix(int64(1_800_000_000+i), 0), nil))
	if err != nil {
		t.Fatal(err)
	}
	return line
}

// The readers see the live log and writer.LocalViewArchives archives, so the server keeps no
// archive past the ones it was given (the rotation alone keeps 50), and forgets the event ids of
// the history it deleted.
func TestLogKeepsOnlyTheHistoryReadersSee(t *testing.T) {
	path := filepath.Join(t.TempDir(), "runtime.jsonl")
	if err := os.WriteFile(path+".9", []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	first := logLine(t, "s1", 0)
	l, err := openRuntimeLog(path, int64(len(first)+1), 2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path + ".9"); !os.IsNotExist(err) {
		t.Fatalf("an archive past the kept ones survived the start: %v", err)
	}
	if result, err := l.append([][]byte{first}); err != nil || result.Accepted != 1 {
		t.Fatalf("append: %+v %v", result, err)
	}
	// Each append rotates: the first line moves to archive 1, then 2, then is deleted.
	for i := 1; i <= 3; i++ {
		if result, err := l.append([][]byte{logLine(t, "s1", i)}); err != nil || result.Accepted != 1 {
			t.Fatalf("append %d: %+v %v", i, result, err)
		}
		if i < 3 {
			if result, _ := l.append([][]byte{first}); result.Duplicates != 1 {
				t.Fatalf("after %d rotations an event still kept was stored again: %+v", i, result)
			}
		}
	}
	matches, _ := filepath.Glob(path + ".*")
	if len(matches) != 2 {
		t.Fatalf("archives on disk = %v, want path.1 and path.2", matches)
	}
	if len(l.seen) != 3 {
		t.Fatalf("digest sets = %d, want one per kept file", len(l.seen))
	}
	if result, _ := l.append([][]byte{first}); result.Accepted != 1 {
		t.Fatalf("the id of a deleted event was still remembered: %+v", result)
	}
}

func TestNewRefusesArchivesNoReaderSees(t *testing.T) {
	testenv.SetHome(t, t.TempDir())
	t.Setenv(endpointconfig.HistoryStoreEnv, "")
	_, _, err := New(Options{DataDir: t.TempDir(), PublicURL: "http://127.0.0.1:1", LogArchives: MaxLogArchives + 1})
	if err == nil || !strings.Contains(err.Error(), fmt.Sprint(MaxLogArchives)) {
		t.Fatalf("New err = %v, want the maximum named", err)
	}
}

// The dashboard readers catch up whatever history store BEACON_HISTORY_DB names; the server's log
// is every device's, so it must never be the operator's own store.
func TestServerKeepsOffTheOperatorsHistory(t *testing.T) {
	testenv.SetHome(t, t.TempDir())
	operator := filepath.Join(t.TempDir(), "history.db")
	t.Setenv(endpointconfig.HistoryStoreEnv, operator)
	dir := t.TempDir()
	s, _, err := New(Options{DataDir: dir, PublicURL: "http://127.0.0.1:1"})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	got := endpointconfig.HistoryStorePath()
	if !strings.HasPrefix(got, dir) {
		t.Fatalf("history store = %s, want a path under the data directory", got)
	}
	if _, err := os.Stat(got); !os.IsNotExist(err) {
		t.Fatalf("the server's history store should not exist: %v", err)
	}
}

// A repository's memory is found however many newer memories other repositories have.
func TestMemoryOfOneRepositoryIsFoundPastThePageOfNewest(t *testing.T) {
	testenv.SetHome(t, t.TempDir())
	t.Setenv(endpointconfig.HistoryStoreEnv, "")
	s, _, err := New(Options{DataDir: t.TempDir(), PublicURL: "http://127.0.0.1:1"})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	put := func(id, repo string, at time.Time) asymptoteobserve.LearningMemoryV1 {
		stamp := asymptoteobserve.FormatTimestamp(at)
		memory := asymptoteobserve.LearningMemoryV1{
			SchemaVersion: asymptoteobserve.LearningSchemaVersion, ID: id, CandidateID: "c-" + id,
			Kind: asymptoteobserve.LearningMemoryKindGotcha, Title: "Lesson " + id, Body: "Do the thing.",
			Project: projectFor(repo, "", ""), CreatedAt: stamp, UpdatedAt: stamp,
		}
		if err := s.memory.PutMemory(memory); err != nil {
			t.Fatal(err)
		}
		return memory
	}
	base := time.Unix(1_800_000_000, 0)
	old := put("api-lesson", "api", base)
	for i := 0; i < memoryScan+5; i++ {
		put(fmt.Sprintf("other-%d", i), "other", base.Add(time.Duration(i+1)*time.Second))
	}
	found, err := s.memories(args{"repository": "api"})
	if err != nil {
		t.Fatal(err)
	}
	if len(found) != 1 || found[0].ID != old.ID {
		t.Fatalf("memories for api = %d, want the one older lesson", len(found))
	}
	all, err := s.memories(args{})
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != memoryScan+6 {
		t.Fatalf("every memory = %d, want %d", len(all), memoryScan+6)
	}

	retired := old
	retired.RetiredAt = asymptoteobserve.FormatTimestamp(base)
	if err := s.memory.PutMemory(retired); err != nil {
		t.Fatal(err)
	}
	if _, err := s.currentMemory(old.ID); err == nil {
		t.Fatal("a retired memory was returned as current")
	}
	superseded := put("superseded", "api", base)
	superseded.SupersededBy = "other-0"
	if err := s.memory.PutMemory(superseded); err != nil {
		t.Fatal(err)
	}
	if _, err := s.currentMemory(superseded.ID); err == nil {
		t.Fatal("a superseded memory was returned as current")
	}
	if _, err := s.currentMemory("other-0"); err != nil {
		t.Fatalf("a current memory: %v", err)
	}
}
