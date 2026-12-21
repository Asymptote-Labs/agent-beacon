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

	// minQueuedEventBytes is the minimum byte accounting charge per queued event so even small
	// events count against the aggregate byte budget.
	minQueuedEventBytes = 256

	// DefaultLockTimeout bounds how long RuntimeLog waits for the runtime log's exclusive lock
	// before failing the write explicitly rather than stalling indefinitely on a shared-log lock.
	DefaultLockTimeout = 2 * time.Second

	// DefaultCloseTimeout bounds how long Writer.Close waits for queued events to flush before
	// cancelling stalled writes and returning ErrCloseTimeout.
	DefaultCloseTimeout = 5 * time.Second
)

// ErrCloseTimeout is returned by Writer.Close when the output writer remained stalled past
// CloseTimeout and unwritten events had to be abandoned.
var ErrCloseTimeout = errors.New("emit: timed out waiting for output writer to flush")

// RuntimeLog is an io.Writer that appends each Write, one event line, to the runtime log at Path,
// as the collector does: under the log's lock, rotated past RotateBytes, with the file modes of
// the log's access mode. Lock waits are bounded by LockTimeout (DefaultLockTimeout when <= 0) so
// an unprivileged lock holder on a shared log cannot stall the privileged writer indefinitely.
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

// WriteContext appends p to the runtime log, failing explicitly if ctx is cancelled or LockTimeout
// elapses while waiting for the lock.
func (l RuntimeLog) WriteContext(ctx context.Context, p []byte) (int, error) {
	wctx, cancel := context.WithTimeout(ctx, l.lockTimeout())
	defer cancel()
	if err := runtimelog.AppendContext(wctx, l.Path, p, l.RotateBytes, runtimelog.DefaultRotateArchives); err != nil {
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
	ev    obs.Event
	bytes int
}

// Writer writes the events for the turns it is given. It is an adapter.Sink.
type Writer struct {
	out          io.Writer
	names        func(string) string
	log          *slog.Logger
	excerpts     *obs.Excerpter
	now          func() time.Time
	queue        chan queuedEvent
	maxBytes     int
	closeTimeout time.Duration
	writeCtx     context.Context
	writeCancel  context.CancelFunc
	done         chan struct{}
	seq          obs.Sequencer
	dropped      atomic.Uint64
	failed       atomic.Uint64

	mu          sync.Mutex // guards closed, queuedBytes, and sends/close on queue
	closed      bool
	queuedBytes int

	unrecordedMu sync.Mutex
	unrecorded   map[string]time.Time // when each app and reason was last reported
}

// New starts a Writer. Close stops it.
func New(cfg Config) *Writer {
	writeCtx, writeCancel := context.WithCancel(context.Background())
	w := &Writer{
		out: cfg.Out, names: cfg.Names, log: cfg.Logger, excerpts: cfg.Excerpts, now: cfg.Now,
		writeCtx: writeCtx, writeCancel: writeCancel,
		done: make(chan struct{}), unrecorded: map[string]time.Time{},
	}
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
	closeTimeout := cfg.CloseTimeout
	if closeTimeout <= 0 {
		closeTimeout = DefaultCloseTimeout
	}
	w.maxBytes = maxBytes
	w.closeTimeout = closeTimeout
	w.queue = make(chan queuedEvent, n)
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
		close(w.queue)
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
		// The output writer did not honor cancellation (non-ContextWriter stuck in I/O); drain any
		// remaining queued items so Dropped accounts for them explicitly and Close never hangs.
		for {
			item, ok := <-w.queue
			if !ok {
				break
			}
			w.releaseBytes(item.bytes)
			w.dropped.Add(1)
		}
	}
	return fmt.Errorf("%w (%d dropped, %d failed)", ErrCloseTimeout, w.dropped.Load(), w.failed.Load())
}

func (w *Writer) enqueue(ev obs.Event) {
	w.mu.Lock()
	closed := w.closed
	w.mu.Unlock()
	if closed {
		w.dropped.Add(1)
		return
	}
	// Sanitize, redact, extract excerpts, and truncate before enqueueing so raw multi-megabyte
	// payloads are never retained in the queue while output is slow or blocked.
	ev = w.prepare(ev)
	size := eventBytes(ev)

	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		w.dropped.Add(1)
		return
	}
	if size > w.maxBytes-w.queuedBytes {
		w.recordDrop()
		return
	}
	select {
	case w.queue <- queuedEvent{ev: ev, bytes: size}:
		w.queuedBytes += size
	default:
		w.recordDrop()
	}
}

func (w *Writer) recordDrop() {
	if w.dropped.Add(1) == 1 {
		w.log.Warn("events are arriving faster than they can be written; dropping some")
	}
}

func (w *Writer) releaseBytes(n int) {
	w.mu.Lock()
	w.queuedBytes -= n
	if w.queuedBytes < 0 {
		w.queuedBytes = 0
	}
	w.mu.Unlock()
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
			if hasCtx {
				_, err = cw.WriteContext(w.writeCtx, payload)
			} else {
				_, err = w.out.Write(payload)
			}
		}
		if err != nil {
			w.failed.Add(1)
			w.log.Warn("writing an event failed", "action", ev.Event.Action, "err", err)
		}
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
	if ev.Prompt != nil {
		n += len(ev.Prompt.ID) + len(ev.Prompt.Text) + len(ev.Prompt.MessageID)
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
			n += anyBytes(ev.GenAI.Input.Messages)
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
