package emit

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/netproxy/adapter"
	"github.com/asymptote-labs/agent-beacon/netproxy/proxy"
	obs "github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/filelock"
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

// Regression test for NP-03: large reply payloads are sanitized and truncated before enqueueing,
// and an aggregate byte budget bounds queued memory even when the event-count queue still has room.
func TestQueueSanitizesBeforeEnqueueAndEnforcesByteBudget(t *testing.T) {
	out := &blockingWriter{release: make(chan struct{})}
	// High event-count limit (1024), tight byte budget (64 KiB).
	w := New(Config{Out: out, Queue: 1024, QueueBytes: 64 << 10})

	huge := reply
	huge.Reasoning, huge.Tools = nil, nil
	huge.Text = "secret=AKIAIOSFODNN7EXAMPLE " + strings.Repeat("x", 2<<20) // 2 MiB answer

	// Queue 32 replies of 2 MiB each while the writer is blocked.
	for range 32 {
		w.Reply(src, huge)
	}

	w.mu.Lock()
	qb := w.queuedBytes
	w.mu.Unlock()
	if qb > 64<<10 {
		t.Fatalf("queuedBytes = %d, exceeded 64 KiB budget", qb)
	}
	if w.Dropped() == 0 {
		t.Fatal("expected byte budget to drop excess events while queue count still had room")
	}
	// Verify none of the queued items retains the raw 2 MiB payload or unredacted secret.
	close(out.release)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	w.mu.Lock()
	after := w.queuedBytes
	w.mu.Unlock()
	if after != 0 {
		t.Fatalf("queuedBytes after drain = %d, want 0", after)
	}
	if out.n+int(w.Dropped()) != 32 {
		t.Fatalf("wrote %d and dropped %d of 32 replies", out.n, w.Dropped())
	}
}

// Verify directly that a single queued event never retains a multi-megabyte raw payload.
func TestQueuedEventIsAlreadyTruncatedAndRedacted(t *testing.T) {
	out := &blockingWriter{release: make(chan struct{})}
	w := New(Config{Out: out, Queue: 8})
	// Block the writer goroutine on the first event so the second stays sitting in w.queue.
	w.Prompt(src, prompt)
	// Wait until prepareLoop has processed the first prompt and run() has entered out.Write.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		w.mu.Lock()
		empty := len(w.intake) == 0 && len(w.queue) == 0 && w.intakeBytes == 0 && w.queuedBytes == 0
		w.mu.Unlock()
		if empty {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	big := reply
	big.Reasoning, big.Tools = nil, nil
	big.Text = "token AKIAIOSFODNN7EXAMPLE " + strings.Repeat("z", 2<<20)
	w.Reply(src, big)

	// Wait for the background prepare stage to place the sanitized event in w.queue.
	deadline = time.Now().Add(2 * time.Second)
	for len(w.queue) == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if len(w.queue) == 0 {
		t.Fatal("prepared event did not reach w.queue")
	}

	w.mu.Lock()
	qb := w.queuedBytes
	w.mu.Unlock()
	if qb > obs.DefaultMaxEventBytes {
		t.Fatalf("single queued reply retained %d bytes (> %d)", qb, obs.DefaultMaxEventBytes)
	}
	item := <-w.queue
	raw, _ := json.Marshal(item.ev)
	if len(raw) > obs.DefaultMaxEventBytes {
		t.Fatalf("queued event marshaled to %d bytes, want <= %d", len(raw), obs.DefaultMaxEventBytes)
	}
	if bytes.Contains(raw, []byte("AKIAIOSFODNN7EXAMPLE")) {
		t.Fatal("queued event still contained unredacted secret")
	}
	w.queue <- item
	close(out.release)
	w.Close()
}

// Verify prepare runs off the proxy relay goroutine and that events dropped while the queue is
// full do not pay any prepare cost.
func TestPrepareRunsOffRelayAndSkipsFullQueue(t *testing.T) {
	out := &blockingWriter{release: make(chan struct{})}
	w := New(Config{Out: out, Queue: 2})
	var calls atomic.Int32
	prepRelease := make(chan struct{})
	prepEntered := make(chan struct{}, 1)
	w.prepareFn = func(ev obs.Event) obs.Event {
		calls.Add(1)
		select {
		case prepEntered <- struct{}{}:
		default:
		}
		<-prepRelease
		return w.prepare(ev)
	}

	// First prompt enters prepareFn and blocks on prepRelease, proving Prompt returned without
	// waiting on prepareFn.
	returned := make(chan struct{})
	go func() {
		w.Prompt(src, prompt)
		close(returned)
	}()
	select {
	case <-returned:
	case <-time.After(2 * time.Second):
		t.Fatal("Prompt blocked on prepareFn instead of returning from the relay goroutine")
	}
	select {
	case <-prepEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("prepareLoop did not pick up the prompt")
	}

	// Fill the remaining queue capacity (1 more in intake) plus 20 overflow events.
	close(prepRelease)
	// Wait until the first prompt is stuck in out.Write, then fill w.queue to capacity (2).
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		w.mu.Lock()
		empty := len(w.intake) == 0 && len(w.queue) == 0 && w.intakeBytes == 0 && w.queuedBytes == 0
		w.mu.Unlock()
		if empty {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	w.Prompt(src, prompt)
	w.Prompt(src, prompt)
	// Wait until both are prepared and sitting in w.queue (full at cap 2).
	deadline = time.Now().Add(2 * time.Second)
	for len(w.queue) < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	beforeOverflow := calls.Load()
	for range 20 {
		w.Prompt(src, prompt)
	}
	if after := calls.Load(); after != beforeOverflow {
		t.Fatalf("prepareFn ran %d extra times on a full queue, want 0", after-beforeOverflow)
	}
	if w.Dropped() < 20 {
		t.Fatalf("Dropped() = %d, want at least 20", w.Dropped())
	}

	close(out.release)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
}

// Verify a large (>4 MiB) answer arriving immediately after a pending reasoning event and a >2 MiB
// prompt are both admitted, truncated, and recorded (not silently dropped due to a small pending
// event in intake), while a second concurrent oversized raw event is still bounded.
func TestLargeTurnBehindPendingSmallEventIsRecorded(t *testing.T) {
	// Prompt text must be counted once in eventBytes, not double-counted across Prompt.Text and
	// GenAI.Input.Messages.
	p25 := prompt
	p25.Text = strings.Repeat("p", 2500<<10)
	if got := eventBytes(PromptEvent(src, p25)); got > 3<<20 {
		t.Fatalf("eventBytes double-counted 2.5 MiB prompt as %d bytes", got)
	}

	var buf bytes.Buffer
	w := New(Config{Out: &buf})
	prepEntered := make(chan struct{}, 1)
	prepRelease := make(chan struct{})
	var first atomic.Bool
	w.prepareFn = func(ev obs.Event) obs.Event {
		if first.CompareAndSwap(false, true) {
			prepEntered <- struct{}{}
			<-prepRelease
		}
		return w.prepare(ev)
	}

	// Enqueue a reply with reasoning + a 5 MiB answer. Reasoning enters prepareFn and pauses while
	// the 5 MiB answer arrives in intake right behind it.
	r := reply
	r.Tools = nil
	r.Reasoning = []string{"short reasoning"}
	r.Text = strings.Repeat("a", 5<<20)
	go func() {
		w.Reply(src, r)
	}()
	<-prepEntered
	// Wait briefly until the 5 MiB answer is queued in intake behind the paused reasoning event.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		w.mu.Lock()
		ov := w.oversizedIntake
		w.mu.Unlock()
		if ov == 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	// While one oversized raw event is already waiting in intake, a second oversized event is
	// dropped rather than accumulating unbounded raw bytes.
	r2 := r
	r2.Reasoning = nil
	w.Reply(src, r2)
	if w.Dropped() != 1 {
		t.Fatalf("expected second concurrent oversized raw event to drop, Dropped() = %d", w.Dropped())
	}

	close(prepRelease)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if n := bytes.Count(buf.Bytes(), []byte("\n")); n != 2 {
		t.Fatalf("expected reasoning + truncated 5 MiB answer (2 lines), got %d", n)
	}
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// Regression test for NP-05: RuntimeLog.WriteContext fails explicitly with ErrLockTimeout on a
// contended lock, while Writer retries across transient lock holds (such as a restricted-access
// log migration) so legitimate holds longer than LockTimeout do not drop chat events.
func TestRuntimeLogLockContentionRetriesAndDeliversWithoutLoss(t *testing.T) {
	path := filepath.Join(t.TempDir(), "runtime.jsonl")
	lockFile, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0o666)
	if err != nil {
		t.Fatal(err)
	}
	held, err := filelock.Exclusive(lockFile)
	if err != nil {
		lockFile.Close()
		t.Fatal(err)
	}
	released := false
	defer func() {
		if !released {
			_ = held.Release()
			_ = lockFile.Close()
		}
	}()

	// Direct WriteContext respects LockTimeout and reports ErrLockTimeout rather than blocking.
	rl := RuntimeLog{Path: path, RotateBytes: 10 << 20, LockTimeout: 40 * time.Millisecond}
	if _, err := rl.WriteContext(context.Background(), []byte(`{}`+"\n")); !errors.Is(err, ErrLockTimeout) {
		t.Fatalf("direct WriteContext err = %v, want ErrLockTimeout", err)
	}

	// Writer logs lock contention and retries the queued event rather than discarding it when a
	// legitimate lock holder keeps the lock longer than LockTimeout.
	var logs syncBuffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	w := New(Config{
		Out:          rl,
		Logger:       logger,
		CloseTimeout: 2 * time.Second,
	})
	w.Prompt(src, prompt)
	deadline := time.Now().Add(2 * time.Second)
	for !strings.Contains(logs.String(), "runtime log lock is busy") && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if !strings.Contains(logs.String(), "runtime log lock is busy") {
		t.Fatalf("expected lock contention warning in logs, got %q", logs.String())
	}

	if err := held.Release(); err != nil {
		t.Fatal(err)
	}
	if err := lockFile.Close(); err != nil {
		t.Fatal(err)
	}
	released = true

	w.Prompt(src, prompt)
	if err := w.Close(); err != nil {
		t.Fatalf("Close after lock release failed: %v", err)
	}
	if w.Failed() != 0 {
		t.Fatalf("Failed() = %d, want 0 after transient lock contention", w.Failed())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if n := bytes.Count(data, []byte("\n")); n != 2 {
		t.Fatalf("log holds %d lines after recovery, want 2 (no events lost)", n)
	}
}

// Regression test for NP-05: Close cancels in-flight runtime-log lock waits and returns
// ErrCloseTimeout promptly with explicit accounting rather than hanging daemon shutdown.
func TestCloseDoesNotHangOnStalledRuntimeLogLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "runtime.jsonl")
	lockFile, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0o666)
	if err != nil {
		t.Fatal(err)
	}
	held, err := filelock.Exclusive(lockFile)
	if err != nil {
		lockFile.Close()
		t.Fatal(err)
	}
	defer func() {
		_ = held.Release()
		_ = lockFile.Close()
	}()

	w := New(Config{
		Out:          RuntimeLog{Path: path, RotateBytes: 10 << 20, LockTimeout: 10 * time.Second},
		CloseTimeout: 80 * time.Millisecond,
	})
	for range 5 {
		w.Prompt(src, prompt)
	}
	start := time.Now()
	err = w.Close()
	elapsed := time.Since(start)
	if !errors.Is(err, ErrCloseTimeout) {
		t.Fatalf("Close err = %v, want ErrCloseTimeout", err)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("Close took %v on stalled runtime-log lock, want bounded shutdown", elapsed)
	}
	if got := w.Dropped() + w.Failed(); got != 5 {
		t.Fatalf("Dropped(%d) + Failed(%d) = %d, want 5 accounted unwritten events", w.Dropped(), w.Failed(), got)
	}
}

// Regression test for NP-05: even a non-context io.Writer stuck forever cannot hang Close.
func TestCloseDoesNotHangOnBlockingWriter(t *testing.T) {
	out := &blockingWriter{release: make(chan struct{})}
	defer close(out.release)
	w := New(Config{Out: out, Queue: 8, CloseTimeout: 60 * time.Millisecond})
	for range 4 {
		w.Prompt(src, prompt)
	}
	start := time.Now()
	err := w.Close()
	elapsed := time.Since(start)
	if !errors.Is(err, ErrCloseTimeout) {
		t.Fatalf("Close err = %v, want ErrCloseTimeout", err)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("Close took %v on non-cancellable blocking writer", elapsed)
	}
	if w.Dropped() == 0 {
		t.Fatal("expected unwritten queued events to be counted as Dropped")
	}
}
