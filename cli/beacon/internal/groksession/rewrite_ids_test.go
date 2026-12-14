package groksession

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionsync"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// logPrompts reads the runtime log and returns the prompt text of every prompt.submitted event by
// its event id, and every id that names more than one distinct prompt.
func logPrompts(t *testing.T, logPath string) (map[string]string, []string) {
	t.Helper()
	f, err := os.Open(logPath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	byID := map[string]map[string]bool{}
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 1<<20), 1<<24)
	for scanner.Scan() {
		var line struct {
			Event struct {
				ID     string `json:"id"`
				Action string `json:"action"`
			} `json:"event"`
			Prompt struct {
				Text string `json:"text"`
			} `json:"prompt"`
		}
		if err := json.Unmarshal(scanner.Bytes(), &line); err != nil {
			t.Fatal(err)
		}
		if line.Event.Action != "prompt.submitted" {
			continue
		}
		if byID[line.Event.ID] == nil {
			byID[line.Event.ID] = map[string]bool{}
		}
		byID[line.Event.ID][line.Prompt.Text] = true
	}
	prompts := map[string]string{}
	var collisions []string
	for id, texts := range byID {
		if len(texts) > 1 {
			collisions = append(collisions, id)
		}
		for text := range texts {
			prompts[text] = id
		}
	}
	return prompts, collisions
}

// rewriteChat rewrites the session's chat_history.jsonl shorter than it was, as Grok does when it
// compacts a session, and makes the session look newer so the next sweep reads it.
func rewriteChat(t *testing.T, sessionDir, prompt string) {
	t.Helper()
	writeFile(t, filepath.Join(sessionDir, "chat_history.jsonl"),
		`{"type":"user","content":"`+prompt+`"}`+"\n"+
			`{"type":"assistant","content":"compacted reply","model_id":"grok-build"}`+"\n")
	touchNewer(t, sessionDir)
}

// After Grok rewrites chat_history.jsonl, its lines are new records at old positions: their events
// get ids of their own, and no event id names two different prompts. chatEventID named an event by
// position alone, so the compacted session's first prompt took the id of the old first prompt.
func TestRewrittenChatEventsGetIdsOfTheirOwn(t *testing.T) {
	root := t.TempDir()
	sessionDir := writeFixtureSession(t, root, "/tmp/project", "session-rewrite")
	opts := CollectOptions{
		Options:     sessionsync.Options{StatePath: filepath.Join(t.TempDir(), "state.json"), LogPath: filepath.Join(t.TempDir(), "runtime.jsonl"), Write: true, UserMode: true},
		SessionsDir: root,
	}
	if _, err := CollectOnce(opts); err != nil {
		t.Fatal(err)
	}
	rewriteChat(t, sessionDir, "compacted prompt")
	if _, err := CollectOnce(opts); err != nil {
		t.Fatal(err)
	}
	// A second compaction, shorter still, gets ids of its own again.
	writeFile(t, filepath.Join(sessionDir, "chat_history.jsonl"), `{"type":"user","content":"compacted twice"}`+"\n")
	touchNewer(t, sessionDir)
	if _, err := CollectOnce(opts); err != nil {
		t.Fatal(err)
	}

	prompts, collisions := logPrompts(t, opts.LogPath)
	if len(collisions) > 0 {
		t.Errorf("event ids naming more than one prompt: %v (prompts by id: %v)", collisions, prompts)
	}
	for _, want := range []string{"compacted prompt", "compacted twice"} {
		if prompts[want] == "" {
			t.Errorf("prompt %q was not recorded: %v", want, prompts)
		}
	}
	if len(prompts) != 3 {
		t.Errorf("recorded %d distinct prompts, want 3: %v", len(prompts), prompts)
	}

	// Nothing new: a further sweep writes nothing.
	if s, err := CollectOnce(opts); err != nil || s.EventsEmitted != 0 {
		t.Errorf("sweep after the rewrites: emitted %d, err %v", s.EventsEmitted, err)
	}
}

// A session whose chat_history.jsonl was never rewritten keeps the event ids its lines' coordinates
// name (sessionsync.EventCoordinate) with no rewrite count, so the count renames nothing already in a
// log, a forwarder's buffer or a shared trace.
func TestChatEventIdsOfANeverRewrittenSessionAreUnchanged(t *testing.T) {
	root := t.TempDir()
	writeFixtureSession(t, root, "/tmp/project", "session-stable")
	opts := CollectOptions{
		Options:     sessionsync.Options{StatePath: filepath.Join(t.TempDir(), "state.json"), LogPath: filepath.Join(t.TempDir(), "runtime.jsonl"), Write: true, UserMode: true},
		SessionsDir: root,
	}
	if _, err := CollectOnce(opts); err != nil {
		t.Fatal(err)
	}
	prompts, _ := logPrompts(t, opts.LogPath)
	var id string
	for text, promptID := range prompts {
		if strings.HasPrefix(text, "run ls") {
			id = promptID
		}
	}
	// The first chat line's first event, keyed as chatEventID keys it with no rewrite.
	want := grokEventID(sessionsync.EventCoordinate("session-stable", 1, "1:prompt.submitted"))
	if id != want {
		t.Fatalf("first prompt's event id = %s, want the unchanged %s", id, want)
	}
}

// Within one version of the file, mapping it again gives the same ids, so a sweep that stops
// partway and resends writes the same events; the same line in another version does not.
func TestChatEventIdsAreStableWithinOneVersionOfTheFile(t *testing.T) {
	root := t.TempDir()
	writeFixtureSession(t, root, "/tmp/project", "session-map")
	store := &Store{Dir: root}
	refs, err := store.List()
	if err != nil || len(refs) != 1 {
		t.Fatalf("List = %v, %v", refs, err)
	}
	data, _, err := store.Read(refs[0])
	if err != nil {
		t.Fatal(err)
	}
	ids := func(rewrites int) []string {
		var out []string
		for _, item := range MapSession(data, MapOptions{ChatRewrites: rewrites}) {
			if item.SourceKind == SourceChat {
				out = append(out, item.Event.Event.ID)
			}
		}
		return out
	}
	first, again, rewritten := ids(1), ids(1), ids(2)
	if len(first) == 0 || strings.Join(first, ",") != strings.Join(again, ",") {
		t.Fatalf("mapping one version twice gave different ids:\n%v\n%v", first, again)
	}
	for i := range first {
		if first[i] == rewritten[i] {
			t.Errorf("chat event %d has the same id in two versions of the file: %s", i, first[i])
		}
	}
}

// A handoff link is named by its prompt's position too, so it takes the rewrite count like every
// other chat event: a rewritten file's link never takes the id of the link the old line produced
// (#1419 review). A file never rewritten keeps the link's original key.
func TestHandoffLinkIdsTakeTheRewriteCount(t *testing.T) {
	root := t.TempDir()
	sessionDir := writeFixtureSession(t, root, "/tmp/project", "session-handoff")
	writeFile(t, filepath.Join(sessionDir, "chat_history.jsonl"),
		`{"type":"user","content":"pick this up `+asymptoteobserve.HandoffMarker("claude_code", "abc")+`"}`+"\n")
	store := &Store{Dir: root}
	refs, err := store.List()
	if err != nil || len(refs) != 1 {
		t.Fatalf("List = %v, %v", refs, err)
	}
	data, _, err := store.Read(refs[0])
	if err != nil {
		t.Fatal(err)
	}
	link := func(rewrites int) string {
		for _, item := range MapSession(data, MapOptions{ChatRewrites: rewrites, Conversation: ConversationChat}) {
			if item.Event.Event.Action == "session.handoff" {
				return item.Event.Event.ID
			}
		}
		t.Fatalf("no session.handoff mapped with %d rewrites", rewrites)
		return ""
	}
	original := grokEventID(sessionsync.EventCoordinate("session-handoff", 1, "handoff"))
	if got := link(0); got != original {
		t.Errorf("never rewritten: handoff link id = %s, want the unchanged %s", got, original)
	}
	if link(1) == link(0) || link(2) == link(1) {
		t.Errorf("handoff link ids are the same across versions of the file: %s %s %s", link(0), link(1), link(2))
	}
}
