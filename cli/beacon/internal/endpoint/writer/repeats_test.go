package writer

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
)

// A session sweep appends its runtime's store long after the live paths reported the same prompt,
// often after the log rotated. Its repeat check reads every file of the local view, so the sweep's
// report of a prompt the export wrote to an archive is marked, and a prompt only the sweep saw is
// not.
func TestRepeatsMarksAReportOfAnArchivedOne(t *testing.T) {
	path := filepath.Join(t.TempDir(), "runtime.jsonl")
	prompt := func(method, text string) schema.Event {
		e := schema.NewEvent(schema.NewEventOptions{Action: "prompt.submitted", Message: "Codex prompt submitted",
			Harness: schema.HarnessInfo{Name: "codex_cli", CollectionMethod: method}})
		e.Session = &schema.SessionInfo{ID: "019a17e0-efe2-7ae3-b558-d333b8e7ce96"}
		e.Prompt = &schema.PromptInfo{Text: text}
		e.Timestamp = "2026-12-21T17:35:28.274Z"
		return e
	}
	if _, err := AppendEvent(prompt(schema.CollectionMethodOTLP, "list the files"), Options{Path: path, UserMode: true}); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path, LocalViewLogPaths(path)[1]); err != nil {
		t.Fatal(err)
	}

	sweep := Options{Path: path, UserMode: true, Repeats: &Repeats{}}
	for _, tc := range []struct {
		text   string
		repeat bool
	}{
		{"list the files", true},
		{"a prompt only the sweep saw", false},
	} {
		if _, err := AppendEvent(prompt(schema.CollectionMethodPoll, tc.text), sweep); err != nil {
			t.Fatal(err)
		}
		line, err := LastLine(path)
		if err != nil {
			t.Fatal(err)
		}
		var written schema.Event
		if err := json.Unmarshal([]byte(line), &written); err != nil {
			t.Fatal(err)
		}
		if written.Event.Repeat != tc.repeat {
			t.Fatalf("sweep's report of %q: event.repeat = %v, want %v", tc.text, written.Event.Repeat, tc.repeat)
		}
	}
}
