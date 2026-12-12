package emit

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/netproxy/adapter"
	"github.com/asymptote-labs/agent-beacon/netproxy/proxy"
	obs "github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

var (
	clock = time.Date(2026, 12, 8, 17, 0, 0, 0, time.UTC)
	src   = adapter.Source{
		Harness: "claude_desktop", Provider: "anthropic", Host: "claude.ai", ClientVersion: "5.11492.5",
		Peer: proxy.Peer{UID: "501", PID: 4242, Executable: "/Applications/Claude.app/Contents/MacOS/Claude"},
	}
	prompt = adapter.Prompt{Conversation: "conv-1", ID: "prompt-1", Text: "What is the weather in Lisbon?", Model: "claude-opus-5-5", Time: clock}
	reply  = adapter.Reply{
		Conversation: "conv-1", Prompt: "prompt-1", ID: "reply-1",
		Text:      "It is sunny in Lisbon, about 18 degrees.",
		Reasoning: []string{"Choosing a tool.", "Comparing the results."},
		Tools: []adapter.ToolCall{
			{ID: "toolu_search", Name: "WebSearch", Input: "Lisbon weather today"},
			{ID: "toolu_widget", Name: "mcp__widgets__weather_fetch"},
		},
		Model: "claude-opus-5-5", Time: clock.Add(5 * time.Second),
	}
)

// write runs turns through a Writer and returns its lines.
func write(t *testing.T, names func(string) string, fn func(w *Writer)) []string {
	t.Helper()
	var buf bytes.Buffer
	w := New(Config{Out: &buf, Names: names})
	fn(w)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	var lines []string
	sc := bufio.NewScanner(&buf)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	return lines
}

var uuid = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// The events for one turn match the golden file, field for field, apart from what depends on the
// machine: the endpoint block, and the event ids derived from whole lines that include it.
func TestTurnEventsMatchGolden(t *testing.T) {
	lines := write(t, func(uid string) string { return map[string]string{"501": "alex"}[uid] }, func(w *Writer) {
		w.Prompt(src, prompt)
		w.Reply(src, reply)
	})
	var got bytes.Buffer
	for _, line := range lines {
		var ev obs.Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatal(err)
		}
		if err := ev.Validate(); err != nil {
			t.Errorf("%s: %v", ev.Event.Action, err)
		}
		if !uuid.MatchString(ev.Event.ID) {
			t.Errorf("%s: event.id %q is not a derived id", ev.Event.Action, ev.Event.ID)
		}
		var m map[string]any
		_ = json.Unmarshal([]byte(line), &m)
		delete(m, "endpoint")
		delete(m["event"].(map[string]any), "id")
		out, _ := json.Marshal(m)
		got.Write(append(out, '\n'))
	}
	golden := filepath.Join("testdata", "turn.golden")
	if os.Getenv("UPDATE_GOLDEN") == "1" {
		if err := os.WriteFile(golden, got.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if got.String() != string(want) {
		t.Fatalf("events differ from %s (UPDATE_GOLDEN=1 rewrites it):\n%s", golden, got.String())
	}
}

// An app no account could be named for is recorded with no user, never as the daemon's account.
func TestAnUnattributedTurnHasNoUser(t *testing.T) {
	t.Setenv("USER", "root")
	lines := write(t, nil, func(w *Writer) { w.Prompt(adapter.Source{Harness: "claude_web", Provider: "anthropic"}, prompt) })
	if len(lines) != 1 || strings.Contains(lines[0], `"user"`) && !strings.Contains(lines[0], `"user":{}`) {
		t.Fatalf("line %s, want no user", lines)
	}
}

func TestSecretsAreRedactedAndLongAnswersCut(t *testing.T) {
	p := prompt
	p.Text = "my key is AKIAIOSFODNN7EXAMPLE, keep it safe"
	r := reply
	r.Reasoning, r.Tools = nil, nil
	r.Text = strings.Repeat("sunny ", 10_000)
	lines := write(t, nil, func(w *Writer) {
		w.Prompt(src, p)
		w.Reply(src, r)
	})
	if strings.Contains(lines[0], "AKIAIOSFODNN7EXAMPLE") {
		t.Errorf("a credential reached the log: %s", lines[0])
	}
	var ev obs.Event
	if err := json.Unmarshal([]byte(lines[1]), &ev); err != nil {
		t.Fatal(err)
	}
	text := ev.GenAI.Output.Messages.([]any)[0].(map[string]any)["parts"].([]any)[0].(map[string]any)["content"].(string)
	if len(text) > obs.ChatAnswerStringLimit+64 || len(text) < obs.ChatAnswerStringLimit/2 {
		t.Errorf("answer kept at %d bytes, want about %d", len(text), obs.ChatAnswerStringLimit)
	}
}

// blockingWriter blocks every Write until released.
type blockingWriter struct {
	release chan struct{}
	mu      sync.Mutex
	n       int
}

func (b *blockingWriter) Write(p []byte) (int, error) {
	<-b.release
	b.mu.Lock()
	b.n++
	b.mu.Unlock()
	return len(p), nil
}

// A stuck disk never holds up the relay: events past the queue are dropped, not waited for.
func TestAFullQueueDropsRatherThanBlocks(t *testing.T) {
	out := &blockingWriter{release: make(chan struct{})}
	w := New(Config{Out: out, Queue: 4})
	done := make(chan struct{})
	go func() {
		for i := 0; i < 50; i++ {
			w.Prompt(src, prompt)
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("reporting turns blocked on a stuck writer")
	}
	if w.Dropped() == 0 {
		t.Fatal("nothing was dropped")
	}
	close(out.release)
	w.Close()
	w.Prompt(src, prompt)
	if out.n+int(w.Dropped()) != 51 {
		t.Fatalf("wrote %d and dropped %d of 51 events", out.n, w.Dropped())
	}
}

// Beacon's own events about the proxy: a refused certificate, and chat traffic that could not be
// read, the latter at most once an hour per app and reason.
func TestSystemEvents(t *testing.T) {
	now := clock
	var buf bytes.Buffer
	w := New(Config{Out: &buf, Now: func() time.Time { return now }})
	w.Bypassed(src, 24*time.Hour)
	w.Unrecorded(src, adapter.WhyUnreadable)
	w.Unrecorded(src, adapter.WhyUnreadable) // within the hour: not again
	w.Unrecorded(src, adapter.WhyUnsupportedEncoding)
	other := src
	other.Peer.UID = "502"
	w.Unrecorded(other, adapter.WhyUnreadable) // another account is told too
	now = now.Add(unrecordedEvery + time.Minute)
	w.Unrecorded(src, adapter.WhyUnreadable)
	w.Close()

	var got []string
	sc := bufio.NewScanner(&buf)
	for sc.Scan() {
		var ev obs.Event
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			t.Fatal(err)
		}
		if err := ev.Validate(); err != nil {
			t.Errorf("%s: %v", ev.Event.Action, err)
		}
		if ev.Event.Kind != "beacon_system" || ev.Event.Category != "system" || ev.Harness.CollectionMethod != "proxy" ||
			ev.User.UID == "" || ev.Session != nil || !obs.IsBeaconOnlyAction(ev.Event.Action) {
			t.Errorf("%s: %+v", ev.Event.Action, ev)
		}
		got = append(got, ev.Event.Action+":"+ev.Error.Type+":"+ev.User.UID)
	}
	want := "proxy.bypassed:certificate_refused:501,proxy.chat_unrecorded:unreadable:501," +
		"proxy.chat_unrecorded:unsupported_encoding:501,proxy.chat_unrecorded:unreadable:502,proxy.chat_unrecorded:unreadable:501"
	if strings.Join(got, ",") != want {
		t.Fatalf("events %v\nwant %s", got, want)
	}
}

// The runtime-log sink appends each event as one line, under the log's lock, as the collector does.
func TestRuntimeLogSink(t *testing.T) {
	path := filepath.Join(t.TempDir(), "logs", "runtime.jsonl")
	w := New(Config{Out: RuntimeLog{Path: path, RotateBytes: 10 << 20}})
	w.Prompt(src, prompt)
	w.Reply(src, reply)
	w.Close()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if n := bytes.Count(data, []byte("\n")); n != 5 {
		t.Fatalf("log holds %d lines, want 5", n)
	}
	if _, err := os.Stat(path + ".lock"); err != nil {
		t.Fatalf("no lock file beside the log: %v", err)
	}
}
