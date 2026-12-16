package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/learning"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/accounthome"
)

func TestContextPreviewMatchesTheOptedInCachedBrief(t *testing.T) {
	home, repo := t.TempDir(), t.TempDir()
	testenv.SetHome(t, home)
	old := accounthome.Dir
	accounthome.Dir = func() (string, error) { return home, nil }
	t.Cleanup(func() { accounthome.Dir = old })
	if err := os.Mkdir(filepath.Join(repo, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(home, "runtime.jsonl")
	project, err := learning.ResolveProject(repo)
	if err != nil {
		t.Fatal(err)
	}
	store := learning.Open(learning.PathForRuntimeLog(log))
	if err := store.PutMemory(asymptoteobserve.LearningMemoryV1{ID: "approved", CandidateID: "candidate", Kind: "gotcha", Title: "Build hooks first", Project: project}); err != nil {
		t.Fatal(err)
	}
	path, err := json.Marshal(repo)
	if err != nil {
		t.Fatal(err)
	}
	line := fmt.Sprintf(`{"timestamp":%q,"origin":"local","event":{"action":"prompt.submitted"},"harness":{"name":"codex"},"session":{"id":"one","working_directory":%s},"prompt":{"text":"Repair the tests"}}`+"\n", time.Now().Add(-time.Minute).UTC().Format(time.RFC3339), path)
	if err := os.WriteFile(log, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(action string, extra ...string) string {
		t.Helper()
		out, err := runBeaconCLI(t, append([]string{"context", action, "--project", repo}, extra...)...)
		if err != nil {
			t.Fatalf("context %s: %v\n%s", action, err, out)
		}
		return out
	}
	if got := run("preview"); got != "" {
		t.Fatalf("off by default: got %q", got)
	}
	run("enable")
	if got := run("preview"); got != "" {
		t.Fatalf("no cache yet: got %q", got)
	}
	run("refresh", "--log-path", log)
	if err := os.Remove(log); err != nil {
		t.Fatal(err)
	}
	if got := run("preview"); !strings.Contains(got, `Asked: "Repair the tests"`) || !strings.Contains(got, `Approved project memory: "Build hooks first"`) {
		t.Fatalf("want cached work and approved memory, got %q", got)
	}
	run("disable")
	if got := run("preview"); got != "" {
		t.Fatalf("disabled: got %q", got)
	}

	// The user job can recreate a cache without another manual refresh.
	run("enable")
	if err := os.WriteFile(log, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	enableSessionSyncConfig(t, true)
	oldSweep := runSessionSweep
	runSessionSweep = func(string, bool, bool) endpointBackfillResult { return endpointBackfillResult{} }
	t.Cleanup(func() { runSessionSweep = oldSweep })
	if out, err := runBeaconCLI(t, "endpoint", "sessions", "sync", "--scheduled", "--user", "--log-path", log); err != nil {
		t.Fatalf("scheduled session sync: %v\n%s", err, out)
	}
	if got := run("preview"); !strings.Contains(got, `Asked: "Repair the tests"`) {
		t.Fatalf("scheduled sync did not refresh the brief: %q", got)
	}
}
