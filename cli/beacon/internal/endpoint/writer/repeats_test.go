package writer

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
)

// A session sweep appends its runtime's store long after the live paths reported the same prompt,
// often after the log rotated. Its repeat check reads every file of the local view, so the sweep's
// report of a prompt the export wrote to an archive is marked, and a prompt only the sweep saw is
// not.
func TestRepeatsMarksAReportOfAnArchivedOne(t *testing.T) {
	path := filepath.Join(t.TempDir(), "runtime.jsonl")
	submitted := time.Now().Add(-10 * time.Minute)
	prompt := func(method, text string) schema.Event { return codexPrompt(method, text, submitted) }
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

// A forwarder that started reading the log after the export's report (a Beacon Cloud connection, the
// Sentinel forwarder's install) never sent it, so the sweep's report of the same prompt is not
// marked: it is the one copy that forwarder sends. Nor is it when where some forwarder started is
// unknown. A report after every forwarder's start is still compared, if it was made within
// RepeatsWindow: a forwarder Beacon does not run records no start, and may have started since an
// older one. The export's report is in an archive, past the tail every append is compared with.
func TestRepeatsComparesOnlyWithReportsEveryForwarderSent(t *testing.T) {
	everyone := func(string) (map[string]int64, bool) { return nil, true }
	for name, tc := range map[string]struct {
		sent   func(path string) (map[string]int64, bool)
		ago    time.Duration
		repeat bool
	}{
		"every forwarder sent it": {everyone, 10 * time.Minute, true},
		"a forwarder started after it": {func(path string) (map[string]int64, bool) {
			archive := LocalViewLogPaths(path)[1]
			return map[string]int64{archive: fileSize(t, archive)}, true
		}, 10 * time.Minute, false},
		"where one started is unknown": {func(string) (map[string]int64, bool) { return nil, false }, 10 * time.Minute, false},
		"made before the window":       {everyone, RepeatsWindow + time.Minute, false},
	} {
		submitted := time.Now().Add(-tc.ago)
		prompt := func(method string) schema.Event { return codexPrompt(method, "list the files", submitted) }
		path := filepath.Join(t.TempDir(), "runtime.jsonl")
		if _, err := AppendEvent(prompt(schema.CollectionMethodOTLP), Options{Path: path, UserMode: true}); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(path, LocalViewLogPaths(path)[1]); err != nil {
			t.Fatal(err)
		}
		if _, err := AppendEvent(prompt(schema.CollectionMethodPoll), Options{Path: path, UserMode: true, Repeats: &Repeats{Sent: tc.sent}}); err != nil {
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
			t.Errorf("%s: event.repeat = %v, want %v", name, written.Event.Repeat, tc.repeat)
		}
	}
}

// codexPrompt is a Codex prompt.submitted of text as the capture path method reports it, submitted
// at submitted: Codex's export and its session file stamp a prompt with the same time.
func codexPrompt(method, text string, submitted time.Time) schema.Event {
	e := schema.NewEvent(schema.NewEventOptions{Action: "prompt.submitted", Message: "Codex prompt submitted",
		Harness: schema.HarnessInfo{Name: "codex_cli", CollectionMethod: method}})
	e.Session = &schema.SessionInfo{ID: "019a17e0-efe2-7ae3-b558-d333b8e7ce96"}
	e.Prompt = &schema.PromptInfo{Text: text}
	e.Timestamp = submitted.UTC().Format(time.RFC3339Nano)
	return e
}

func fileSize(t *testing.T, path string) int64 {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.Size()
}
