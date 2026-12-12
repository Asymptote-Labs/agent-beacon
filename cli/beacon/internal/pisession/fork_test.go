package pisession

import (
	"bufio"
	"encoding/json"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionsync"
	"os"
	"path/filepath"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/piformat"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// A fork or branch starts a new session file whose header names the parent's transcript, and
// copies the parent's entries ahead of its own, each keeping its entry id and timestamp. The
// copies are replays of the parent: the copied call names the parent's call. An entry of the
// fork's own is its own, even when its eight-hex id happens to equal one of the parent's.
func TestAForksCopiedEntriesAreReplaysOfItsParent(t *testing.T) {
	dir := t.TempDir()
	sessions := filepath.Join(dir, "sessions")
	if err := os.MkdirAll(sessions, 0o755); err != nil {
		t.Fatal(err)
	}
	parentPath := filepath.Join(sessions, "2026-12-01T00-00-00-000Z_parent.jsonl")
	shared := []string{
		`{"type":"message","id":"a1a1a1a1","parentId":null,"timestamp":"2026-12-01T00:00:01.000Z","message":{"role":"user","content":[{"type":"text","text":"list the files"}]}}`,
		`{"type":"message","id":"a2a2a2a2","parentId":"a1a1a1a1","timestamp":"2026-12-01T00:00:02.000Z","message":{"role":"assistant","content":[{"type":"toolCall","id":"toolu_ls","name":"bash","arguments":{"command":"ls"}}]}}`,
		`{"type":"message","id":"a3a3a3a3","parentId":"a2a2a2a2","timestamp":"2026-12-01T00:00:03.000Z","message":{"role":"toolResult","toolCallId":"toolu_ls","toolName":"bash","content":[{"type":"text","text":"README.md"}]}}`,
	}
	writePiJSONL(t, parentPath, append([]string{`{"type":"session","version":3,"id":"parent","timestamp":"2026-12-01T00:00:00.000Z","cwd":"/work"}`}, shared...))
	// Encoded as Pi writes it: a Windows path's backslashes are escapes in a JSON string.
	parentJSON, err := json.Marshal(parentPath)
	if err != nil {
		t.Fatal(err)
	}
	writePiJSONL(t, filepath.Join(sessions, "2026-12-01T00-01-00-000Z_fork.jsonl"), append(append(
		[]string{`{"type":"session","version":3,"id":"fork","timestamp":"2026-12-01T00:01:00.000Z","cwd":"/work","parentSession":` + string(parentJSON) + `}`},
		shared...),
		`{"type":"message","id":"a1a1a1a1","parentId":"a3a3a3a3","timestamp":"2026-12-01T00:01:01.000Z","message":{"role":"user","content":[{"type":"text","text":"now count them"}]}}`,
		`{"type":"message","id":"b2b2b2b2","parentId":"a1a1a1a1","timestamp":"2026-12-01T00:01:02.000Z","message":{"role":"assistant","content":[{"type":"toolCall","id":"toolu_wc","name":"bash","arguments":{"command":"ls | wc -l"}}]}}`,
	))
	logPath := filepath.Join(dir, "runtime.jsonl")
	if _, err := Runtime.CollectOnce(piformat.CollectOptions{Options: sessionsync.Options{StatePath: filepath.Join(dir, "state.json"), LogPath: logPath, Write: true, UserMode: true}, SessionsDir: sessions}); err != nil {
		t.Fatal(err)
	}

	parent := map[string]*asymptoteobserve.ActionInfo{}
	var forkCalls, forkPrompts []schema.Event
	for _, ev := range readLog(t, logPath) {
		switch {
		case ev.Session.ID == "parent" && ev.Action != nil:
			parent[ev.Event.Action] = ev.Action
		case ev.Session.ID == "fork" && ev.Event.Category == "prompt":
			forkPrompts = append(forkPrompts, ev)
		case ev.Session.ID == "fork" && ev.Tool != nil:
			forkCalls = append(forkCalls, ev)
		}
	}
	if len(forkCalls) != 3 {
		t.Fatalf("fork calls = %d, want the copied call and result and its own call", len(forkCalls))
	}
	for _, copied := range forkCalls[:2] {
		want := parent[copied.Event.Action]
		if want == nil || copied.Action == nil || copied.Action.ID != want.ID || copied.Action.ReplayOf != "parent" {
			t.Fatalf("copied %s action = %+v, want the parent's %+v as a replay", copied.Event.Action, copied.Action, want)
		}
	}
	if own := forkCalls[2].Action; own == nil || own.ReplayOf != "" {
		t.Fatalf("fork's own call action = %+v, want an action of its own", own)
	}
	if len(forkPrompts) != 2 || forkPrompts[1].Action != nil {
		t.Fatalf("fork prompts = %+v, want the copy and its own, the one whose id collides unmarked", forkPrompts)
	}
}

func readLog(t *testing.T, path string) []schema.Event {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []schema.Event
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 4<<20)
	for scanner.Scan() {
		var ev schema.Event
		if err := json.Unmarshal(scanner.Bytes(), &ev); err != nil {
			t.Fatal(err)
		}
		out = append(out, ev)
	}
	return out
}
