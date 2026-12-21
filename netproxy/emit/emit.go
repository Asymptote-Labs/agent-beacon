// Package emit turns the prompts and replies the adapters read into Beacon endpoint events, shaped
// as the browser extension's chats are once the collector writes them, and writes them as JSON
// lines.
//
// The events carry harness.collection_method "proxy" and the account the kernel names as the owner
// of the app's connection, never the daemon's own. Writing happens on a goroutine of its own, so the
// proxy's relay, which reports turns, never waits on the disk.
package emit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/asymptote-labs/agent-beacon/netproxy/adapter"
	obs "github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/runtimelog"
)

// unrecordedEvery is how often a proxy.chat_unrecorded event is written for one app and reason:
// once a vendor changes its format, every turn fails to read, and one event an hour says so.
const (
	unrecordedEvery = time.Hour

	// DefaultQueueBytes bounds the aggregate retained bytes of sanitized events waiting in a
	// Writer's queue before new events are dropped.
	DefaultQueueBytes = 8 << 20

	// defaultIntakeBytes bounds raw unprepared event bytes awaiting the background prepare stage
	// so multi-megabyte payloads cannot pile up before sanitization and truncation.
	defaultIntakeBytes = 4 << 20

	// minQueuedEventBytes is the minimum byte accounting charge per queued event so even small
	// events count against the aggregate byte budget.
	minQueuedEventBytes = 256

	// DefaultLockTimeout bounds each runtime-log lock wait attempt before reporting contention
	// via ErrLockTimeout (and retrying while the Writer is still open).
	DefaultLockTimeout = 2 * time.Second

	// DefaultCloseTimeout bounds how long Writer.Close waits for queued events to flush before
	// cancelling stalled writes and returning ErrCloseTimeout.
	DefaultCloseTimeout = 5 * time.Second
)

var (
	// ErrCloseTimeout is returned by Writer.Close when the output writer remained stalled past
	// CloseTimeout and unwritten events had to be abandoned.
	ErrCloseTimeout = errors.New("emit: timed out waiting for output writer to flush")

	// ErrLockTimeout is returned by RuntimeLog.WriteContext when LockTimeout elapses while
	// waiting for the runtime log's exclusive lock and the caller's context is still active.
	ErrLockTimeout = errors.New("emit: timed out waiting for runtime log lock")
)

// RuntimeLog is an io.Writer that appends each Write, one event line, to the runtime log at Path,
// as the collector does: under the log's lock, rotated past RotateBytes, with the file modes of
// the log's access mode. Each lock wait is bounded by LockTimeout (DefaultLockTimeout when <= 0),
// returning ErrLockTimeout when the lock stays busy so callers can log contention and retry until
// shutdown cancels the context.
type RuntimeLog struct {
	Path        string
	RotateBytes int64
	LockTimeout time.Duration
}

func (l RuntimeLog) lockTimeout() time.Duration {
	if l.LockTimeout > 0 {
		return l.LockTimeout
	}
	return DefaultLockTimeout
}

func (l RuntimeLog) Write(p []byte) (int, error) {
	return l.WriteContext(context.Background(), p)
}

// WriteContext appends p to the runtime log, failing with ErrLockTimeout if LockTimeout elapses
// while waiting for the lock (while ctx is still active), or with ctx's error if ctx is cancelled.
func (l RuntimeLog) WriteContext(ctx context.Context, p []byte) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	wctx, cancel := context.WithTimeout(ctx, l.lockTimeout())
	defer cancel()
	if err := runtimelog.AppendContext(wctx, l.Path, p, l.RotateBytes, runtimelog.DefaultRotateArchives); err != nil {
		if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
			return 0, fmt.Errorf("%w: %w", ErrLockTimeout, err)
		}
		return 0, err
	}
	return len(p), nil
}

type contextWriter interface {
	WriteContext(context.Context, []byte) (int, error)
}

// Config configures a Writer.
type Config struct {
	// Out receives one JSON line per event.
	Out io.Writer
	// Names resolves an account's uid to its name; nil leaves user.name empty.
	Names func(uid string) string
	// Logger receives write failures. Nil discards them.
	Logger *slog.Logger
	// Queue is how many events may wait to be written before new ones are dropped. Zero is 1024.
	Queue int
	// QueueBytes bounds the aggregate retained bytes of queued events before new ones are dropped.
	// Zero is DefaultQueueBytes.
	QueueBytes int
	// CloseTimeout bounds how long Close waits for queued events to flush before cancelling stalled
	// writes and returning ErrCloseTimeout. Zero is DefaultCloseTimeout.
	CloseTimeout time.Duration
	// Excerpts keeps, for each text the log cuts, the excerpts the active rules would match on.
	// Nil keeps none.
	Excerpts *obs.Excerpter
	// Now is the clock for Beacon's own events; nil is time.Now.
	Now func() time.Time
}

type queuedEvent struct {
	ev        obs.Event
	bytes     int
	oversized bool
}

// Writer writes the events for the turns it is given. It is an adapter.Sink.
type Writer struct {
	out            io.Writer
	names          func(string) string
	log            *slog.Logger
	excerpts       *obs.Excerpter
	now            func() time.Time
	prepareFn      func(obs.Event) obs.Event // test hook; defaults to w.prepare
	intake         chan queuedEvent
	queue          chan queuedEvent
	intakeMaxBytes int
	maxBytes       int
	closeTimeout   time.Duration
	writeCtx       context.Context
	writeCancel    context.CancelFunc
	prepDone       chan struct{}
	done           chan struct{}
	seq            obs.Sequencer
	dropped        atomic.Uint64
	failed         atomic.Uint64

	mu              sync.Mutex // guards closed, intakeBytes, oversizedIntake, queuedBytes, and sends/close on intake
	closed          bool
	intakeBytes     int
	oversizedIntake int
	queuedBytes     int

	unrecordedMu sync.Mutex
	unrecorded   map[string]time.Time // when each app and reason was last reported
}

// New starts a Writer. Close stops it.
func New(cfg Config) *Writer {
	writeCtx, writeCancel := context.WithCancel(context.Background())
	w := &Writer{
		out: cfg.Out, names: cfg.Names, log: cfg.Logger, excerpts: cfg.Excerpts, now: cfg.Now,
		writeCtx: writeCtx, writeCancel: writeCancel,
		prepDone: make(chan struct{}), done: make(chan struct{}), unrecorded: map[string]time.Time{},
	}
	w.prepareFn = w.prepare
	if w.log == nil {
		w.log = slog.New(slog.DiscardHandler)
	}
	if w.now == nil {
		w.now = time.Now
	}
	n := cfg.Queue
	if n <= 0 {
		n = 1024
	}
	maxBytes := cfg.QueueBytes
	if maxBytes <= 0 {
		maxBytes = DefaultQueueBytes
	}
	intakeMaxBytes := maxBytes
	if intakeMaxBytes > defaultIntakeBytes {
		intakeMaxBytes = defaultIntakeBytes
	}
	closeTimeout := cfg.CloseTimeout
	if closeTimeout <= 0 {
		closeTimeout = DefaultCloseTimeout
	}
	w.maxBytes = maxBytes
	w.intakeMaxBytes = intakeMaxBytes
	w.closeTimeout = closeTimeout
	w.intake = make(chan queuedEvent, n)
	w.queue = make(chan queuedEvent, n)
	go w.prepareLoop()
	go w.run()
	return w
}

// Prompt queues the event for a prompt.
func (w *Writer) Prompt(src adapter.Source, p adapter.Prompt) { w.enqueue(PromptEvent(src, p)) }

// Reply queues the events for a reply, preparing and enqueueing each one as it is built so
// raw reply content is never held in duplicate across the queue.
func (w *Writer) Reply(src adapter.Source, r adapter.Reply) {
	if len(r.Reasoning) > 0 {
		w.enqueue(replyReasoningEvent(src, r))
	}
	for _, call := range r.Tools {
		w.enqueue(replyToolEvent(src, r, call))
	}
	w.enqueue(replyAnswerEvent(src, r))
}

// Unrecorded queues a proxy.chat_unrecorded event for a chat request or reply an adapter could not
// read, at most once an hour for each account, app and reason, so every account whose turns go
// unrecorded is told.
func (w *Writer) Unrecorded(src adapter.Source, why string) {
	now := w.now()
	key := src.Peer.UID + "\x00" + src.Harness + "\x00" + src.Peer.Executable + "\x00" + why
	w.unrecordedMu.Lock()
	last, seen := w.unrecorded[key]
	if seen && now.Sub(last) < unrecordedEvery {
		w.unrecordedMu.Unlock()
		return
	}
	if len(w.unrecorded) >= 256 {
		clear(w.unrecorded) // a bound, not a cache: an app reported again early is harmless
	}
	w.unrecorded[key] = now
	w.unrecordedMu.Unlock()

	ev := systemEvent(src, obs.ActionProxyChatUnrecorded, now)
	ev.Error = &obs.ErrorInfo{Type: why}
	ev.Message = "a chat on " + src.Host + " went through beacon-netd unrecorded: " + why
	w.enqueue(ev)
}

// Bypassed queues the proxy.bypassed event for an app that refused the proxy's certificate: its
// traffic to src.Host is tunneled without being read until the bypass expires.
func (w *Writer) Bypassed(src adapter.Source, until time.Duration) {
	ev := systemEvent(src, obs.ActionProxyBypassed, w.now())
	ev.Error = &obs.ErrorInfo{Type: "certificate_refused"}
	program := src.Peer.Executable
	if program == "" {
		program = "an app"
	}
	ev.Message = program + " refused beacon-netd's certificate for " + src.Host +
		"; its chats there are not recorded for " + until.String()
	w.enqueue(ev)
}

// Dropped is how many events were dropped because the queue was full, closed, or abandoned on a
// timed-out shutdown.
func (w *Writer) Dropped() uint64 { return w.dropped.Load() }

// Failed is how many events failed to write to the output (including runtime-log lock timeouts).
func (w *Writer) Failed() uint64 { return w.failed.Load() }

// Close writes what is queued (up to CloseTimeout) and stops the Writer. Events given after Close
// are dropped. If the output writer remains stalled past CloseTimeout, Close cancels in-flight
// context-aware writes, counts abandoned queued events in Dropped, and returns ErrCloseTimeout.
func (w *Writer) Close() error {
	w.mu.Lock()
	if !w.closed {
		w.closed = true
		close(w.intake)
	}
	w.mu.Unlock()

	timer := time.NewTimer(w.closeTimeout)
	defer timer.Stop()
	select {
	case <-w.done:
		w.writeCancel()
		return nil
	case <-timer.C:
	}

	w.writeCancel()
	grace := time.NewTimer(500 * time.Millisecond)
	defer grace.Stop()
	select {
	case <-w.done:
	case <-grace.C:
		// Wait for prepareLoop (which does not touch w.out) to finish draining w.intake and close
		// w.queue, then drain any remaining items from w.queue so Dropped accounts for them
		// explicitly even when a non-context io.Writer is stuck in I/O.
		<-w.prepDone
		for item := range w.queue {
			w.releaseBytes(item.bytes)
			w.dropped.Add(1)
		}
	}
	return fmt.Errorf("%w (%d dropped, %d failed)", ErrCloseTimeout, w.dropped.Load(), w.failed.Load())
}

// enqueue hands ev to the background prepare stage without running redaction or excerpt scanning
// on the proxy relay goroutine. It checks queue count and byte budgets upfront so overloaded
// events are dropped immediately without doing any prepare work.
func (w *Writer) enqueue(ev obs.Event) {
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		w.dropped.Add(1)
		return
	}
	if w.queuedBytes >= w.maxBytes || len(w.intake)+len(w.queue) >= cap(w.queue) {
		w.mu.Unlock()
		w.recordDrop()
		return
	}
	w.mu.Unlock()

	rawSize := eventBytes(ev)

	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		w.dropped.Add(1)
		return
	}
	if w.queuedBytes >= w.maxBytes || len(w.intake)+len(w.queue) >= cap(w.queue) {
		w.recordDrop()
		return
	}
	oversized := false
	if rawSize > w.intakeMaxBytes-w.intakeBytes {
		// Allow at most one over-budget raw event in intake at a time so a large prompt or answer
		// arriving behind a pending small event (e.g. reasoning) is truncated and recorded rather
		// than silently dropped, while preventing unbounded raw-payload buildup.
		if w.oversizedIntake > 0 {
			w.recordDrop()
			return
		}
		oversized = true
	}
	select {
	case w.intake <- queuedEvent{ev: ev, bytes: rawSize, oversized: oversized}:
		if oversized {
			w.oversizedIntake++
		} else {
			w.intakeBytes += rawSize
		}
	default:
		w.recordDrop()
	}
}

func (w *Writer) recordDrop() {
	if w.dropped.Add(1) == 1 {
		w.log.Warn("events are arriving faster than they can be written; dropping some")
	}
}

func (w *Writer) releaseIntakeLocked(item queuedEvent) {
	if item.oversized {
		if w.oversizedIntake > 0 {
			w.oversizedIntake--
		}
		return
	}
	w.intakeBytes -= item.bytes
	if w.intakeBytes < 0 {
		w.intakeBytes = 0
	}
}

func (w *Writer) releaseIntake(item queuedEvent) {
	w.mu.Lock()
	w.releaseIntakeLocked(item)
	w.mu.Unlock()
}

func (w *Writer) releaseBytes(n int) {
	w.mu.Lock()
	w.queuedBytes -= n
	if w.queuedBytes < 0 {
		w.queuedBytes = 0
	}
	w.mu.Unlock()
}

// prepareLoop sanitizes, redacts, extracts excerpts from, and truncates raw events off the proxy
// relay goroutine before placing them into the byte-bounded output queue, so neither the relay
// stalls on redaction nor raw multi-megabyte payloads pile up behind a slow or blocked sink.
func (w *Writer) prepareLoop() {
	defer close(w.prepDone)
	defer close(w.queue)
	for item := range w.intake {
		if w.writeCtx.Err() != nil {
			w.releaseIntake(item)
			w.dropped.Add(1)
			continue
		}
		w.mu.Lock()
		full := w.queuedBytes >= w.maxBytes || len(w.queue) >= cap(w.queue)
		w.mu.Unlock()
		if full {
			w.releaseIntake(item)
			w.recordDrop()
			continue
		}

		ev := w.prepareFn(item.ev)
		size := eventBytes(ev)

		w.mu.Lock()
		w.releaseIntakeLocked(item)
		if w.writeCtx.Err() != nil {
			w.mu.Unlock()
			w.dropped.Add(1)
			continue
		}
		if size > w.maxBytes-w.queuedBytes {
			w.mu.Unlock()
			w.recordDrop()
			continue
		}
		select {
		case w.queue <- queuedEvent{ev: ev, bytes: size}:
			w.queuedBytes += size
		default:
			w.recordDrop()
		}
		w.mu.Unlock()
	}
}

func (w *Writer) run() {
	defer close(w.done)
	cw, hasCtx := w.out.(contextWriter)
	for item := range w.queue {
		w.releaseBytes(item.bytes)
		if w.writeCtx.Err() != nil {
			w.dropped.Add(1)
			continue
		}

		ev := item.ev
		if w.names != nil && ev.User.UID != "" {
			ev.User.Name = obs.TruncateString(w.names(ev.User.UID), obs.DefaultStringLimit)
		}
		line, err := w.line(ev)
		if err == nil {
			payload := append(line, '\n')
			err = w.writePayload(cw, hasCtx, payload, ev.Event.Action)
		}
		if err != nil {
			w.failed.Add(1)
			w.log.Warn("writing an event failed", "action", ev.Event.Action, "err", err)
		}
	}
}

func (w *Writer) writePayload(cw contextWriter, hasCtx bool, payload []byte, action string) error {
	if !hasCtx {
		_, err := w.out.Write(payload)
		return err
	}
	warned := false
	for {
		_, err := cw.WriteContext(w.writeCtx, payload)
		if err == nil {
			return nil
		}
		if errors.Is(err, ErrLockTimeout) && w.writeCtx.Err() == nil {
			if !warned {
				warned = true
				w.log.Warn("runtime log lock is busy; retrying write", "action", action, "err", err)
			}
			continue
		}
		return err
	}
}

// prepare stamps, redacts, extracts excerpts from, and truncates ev to the runtime log limits.
func (w *Writer) prepare(ev obs.Event) obs.Event {
	opts := obs.EventSanitizeOptions{RedactSecrets: true, Excerpts: w.excerpts}
	if obs.HarnessIsChatApp(ev.Harness.Name) {
		opts.GenAIOutputLimit = obs.ChatAnswerStringLimit
	}
	return obs.PrepareEventForWrite(ev, obs.DefaultMaxEventBytes, opts)
}

// line finishes an already-prepared event for the runtime log: sequenced, checked, marshaled, and
// named by the id derived from its content.
func (w *Writer) line(ev obs.Event) ([]byte, error) {
	ev.Sequence = w.seq.Next()
	if err := ev.Validate(); err != nil {
		return nil, err
	}
	data, err := json.Marshal(ev)
	if err != nil {
		return nil, err
	}
	return obs.FitEventLine(data, obs.DefaultMaxEventBytes, func(id string) ([]byte, error) {
		ev.Event.ID = id
		return json.Marshal(ev)
	})
}

// eventBytes estimates the retained in-memory byte footprint of a prepared event for queue
// budgeting.
func eventBytes(ev obs.Event) int {
	n := len(ev.Timestamp) + len(ev.Message) + len(ev.Event.Action) + len(ev.Event.Category) +
		len(ev.Event.Kind) + len(ev.Event.ID) + len(ev.User.UID) + len(ev.User.Name) +
		len(ev.Harness.Name) + len(ev.Harness.Version) + len(ev.Harness.ExecutablePath) +
		len(ev.Harness.CollectionMethod) + len(ev.Model)
	if ev.Session != nil {
		n += len(ev.Session.ID)
	}
	promptTextBytes := 0
	if ev.Prompt != nil {
		n += len(ev.Prompt.ID) + len(ev.Prompt.MessageID)
		promptTextBytes = len(ev.Prompt.Text)
	}
	if ev.Content != nil {
		n += len(ev.Content.Hash) + len(ev.Content.Retention)
		for _, ex := range ev.Content.Excerpts {
			n += len(ex.Field) + len(ex.Text)
		}
	}
	if ev.Tool != nil {
		n += len(ev.Tool.Name) + len(ev.Tool.Command) + len(ev.Tool.Path) + len(ev.Tool.Argument)
	}
	if ev.MCP != nil {
		n += len(ev.MCP.Server) + len(ev.MCP.Tool)
	}
	if ev.Error != nil {
		n += len(ev.Error.Type)
	}
	if ev.Meeting != nil {
		n += len(ev.Meeting.ID) + len(ev.Meeting.Title) + len(ev.Meeting.Start)
		for _, p := range ev.Meeting.Participants {
			n += len(p)
		}
	}
	inputBytes := 0
	if ev.GenAI != nil {
		if ev.GenAI.Conversation != nil {
			n += len(ev.GenAI.Conversation.ID)
		}
		if ev.GenAI.Provider != nil {
			n += len(ev.GenAI.Provider.Name)
		}
		if ev.GenAI.Request != nil {
			n += len(ev.GenAI.Request.Model)
		}
		if ev.GenAI.Response != nil {
			n += len(ev.GenAI.Response.ID) + len(ev.GenAI.Response.Model)
		}
		if ev.GenAI.Input != nil {
			inputBytes = anyBytes(ev.GenAI.Input.Messages)
		}
		if ev.GenAI.Output != nil {
			n += anyBytes(ev.GenAI.Output.Messages)
		}
		if ev.GenAI.Tool != nil {
			n += len(ev.GenAI.Tool.Name)
			if ev.GenAI.Tool.Call != nil {
				n += len(ev.GenAI.Tool.Call.ID) + anyBytes(ev.GenAI.Tool.Call.Arguments)
			}
		}
	}
	// Prompt.Text and GenAI.Input.Messages share the same underlying prompt string; count once.
	n += max(promptTextBytes, inputBytes)
	n += anyBytes(ev.Raw)
	if n < minQueuedEventBytes {
		return minQueuedEventBytes
	}
	return n
}

func anyBytes(v any) int {
	switch x := v.(type) {
	case nil:
		return 0
	case string:
		return len(x)
	case []byte:
		return len(x)
	case []string:
		n := 0
		for _, s := range x {
			n += len(s)
		}
		return n
	case []any:
		n := 0
		for _, item := range x {
			n += anyBytes(item)
		}
		return n
	case map[string]any:
		n := 0
		for k, val := range x {
			n += len(k) + anyBytes(val)
		}
		return n
	default:
		return 16
	}
}

// PromptEvent is the prompt.submitted event for a prompt.
func PromptEvent(src adapter.Source, p adapter.Prompt) obs.Event {
	ev := base(src, "prompt.submitted", p.Conversation, p.ID, p.Model, p.Time)
	text := strings.TrimSpace(p.Text)
	ev.Prompt.Text = text
	ev.Content = obs.ContentMarker(text)
	ev.GenAI.Input = &obs.GenAIInputInfo{Messages: obs.TextInputMessages(text)}
	ev.Meeting = meetingInfo(p.Meeting)
	return ev
}

// meetingInfo is the event's meeting block, or nil for a turn about no meeting.
func meetingInfo(m *adapter.Meeting) *obs.MeetingInfo {
	if m == nil {
		return nil
	}
	return &obs.MeetingInfo{ID: m.ID, Title: m.Title, Start: m.Start, Participants: m.Participants}
}

// ReplyEvents are the events for a finished reply, in order: what the app showed of the model's
// reasoning, one event per tool the model used, then the answer, as agent.message, the action of
// an agent's reply on every capture path. A tool reached over MCP is mcp.tool_invoked with its
// server and tool (asymptoteobserve.MCPToolCall); any other is tool.invoked.
//
// The answer's content marker is measured against what the writer keeps of it
// (asymptoteobserve.AnswerMarker): a chat app's answer keeps ChatAnswerStringLimit, so an answer
// past the 4 KB content limit that is stored whole does not read as cut.
func ReplyEvents(src adapter.Source, r adapter.Reply) []obs.Event {
	var out []obs.Event
	if len(r.Reasoning) > 0 {
		out = append(out, replyReasoningEvent(src, r))
	}
	for _, call := range r.Tools {
		out = append(out, replyToolEvent(src, r, call))
	}
	out = append(out, replyAnswerEvent(src, r))
	return out
}

func replyReasoningEvent(src adapter.Source, r adapter.Reply) obs.Event {
	ev := base(src, "agent.reasoning", r.Conversation, r.Prompt, r.Model, r.Time)
	ev.GenAI.Output = &obs.GenAIOutputInfo{Messages: obs.ReasoningOutputMessages(strings.Join(r.Reasoning, "\n"))}
	ev.Meeting = meetingInfo(r.Meeting)
	return ev
}

func replyToolEvent(src adapter.Source, r adapter.Reply, call adapter.ToolCall) obs.Event {
	action, mcp, ok := obs.MCPToolCall(src.Harness, call.Name)
	if !ok {
		action = "tool.invoked"
	}
	ev := base(src, action, r.Conversation, r.Prompt, r.Model, r.Time)
	ev.Message += " " + call.Name
	ev.Tool = &obs.ToolInfo{Name: call.Name}
	ev.MCP = mcp
	ev.GenAI.Tool = &obs.GenAIToolInfo{Name: call.Name, Call: &obs.GenAIToolCallInfo{ID: call.ID}}
	if call.Input != "" {
		ev.GenAI.Tool.Call.Arguments = call.Input
	}
	ev.Meeting = meetingInfo(r.Meeting)
	return ev
}

func replyAnswerEvent(src adapter.Source, r adapter.Reply) obs.Event {
	ev := base(src, "agent.message", r.Conversation, r.Prompt, r.Model, r.Time)
	ev.Content = obs.AnswerMarker(src.Harness, r.Text)
	ev.GenAI.Output = &obs.GenAIOutputInfo{Messages: obs.TextOutputMessages(r.Text)}
	ev.GenAI.Response = &obs.GenAIResponseInfo{ID: r.ID, Model: r.Model}
	ev.Meeting = meetingInfo(r.Meeting)
	return ev
}

// systemEvent is the base of Beacon's own events about the proxy: about an app's connection rather
// than a turn, so with no session.
func systemEvent(src adapter.Source, action string, t time.Time) obs.Event {
	ev := obs.NewEvent(obs.NewEventOptions{
		Action:   action,
		Category: "system",
		Severity: obs.SeverityLow,
		Harness: obs.HarnessInfo{
			Name:             src.Harness,
			ExecutablePath:   src.Peer.Executable,
			CollectionMethod: obs.CollectionMethodProxy,
		},
		Fidelity: obs.FidelityObserved,
	})
	ev.Event.Kind = "beacon_system"
	ev.Timestamp = obs.FormatTimestamp(t)
	ev.User = obs.UserInfo{UID: src.Peer.UID}
	ev.Raw = map[string]interface{}{"proxy": proxyRaw(src)}
	return ev
}

func proxyRaw(src adapter.Source) map[string]interface{} {
	raw := map[string]interface{}{"host": src.Host}
	if src.Peer.PID > 0 {
		raw["pid"] = src.Peer.PID
	}
	return raw
}

// base is what every event of a turn carries, in the category its action has on every capture
// path (asymptoteobserve.InferEventCategory).
func base(src adapter.Source, action, conversation, promptID, model string, t time.Time) obs.Event {
	ev := obs.NewEvent(obs.NewEventOptions{
		Action:   action,
		Category: obs.InferEventCategory(action),
		Harness: obs.HarnessInfo{
			Name:             src.Harness,
			Version:          src.ClientVersion,
			ExecutablePath:   src.Peer.Executable,
			CollectionMethod: obs.CollectionMethodProxy,
		},
		Fidelity: obs.FidelityObserved,
		Message:  src.Harness + " " + action,
	})
	ev.Timestamp = obs.FormatTimestamp(t)
	// The account that owns the app's connection, as the kernel records it. Never the daemon's
	// own account, which NewEvent read from the environment: an app nobody could be named for is
	// recorded with no user rather than as root.
	ev.User = obs.UserInfo{UID: src.Peer.UID}
	ev.Session = &obs.SessionInfo{ID: conversation}
	ev.Prompt = &obs.PromptInfo{ID: promptID}
	ev.GenAI = &obs.GenAIInfo{
		Conversation: &obs.GenAIConversationInfo{ID: conversation},
		Provider:     &obs.GenAIProviderInfo{Name: src.Provider},
	}
	if model != "" {
		ev.GenAI.Request = &obs.GenAIRequestInfo{Model: model}
		ev.Model, _ = obs.SplitModelProvider(model)
	}
	ev.Raw = map[string]interface{}{"proxy": proxyRaw(src)}
	return ev
}
