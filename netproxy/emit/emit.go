// Package emit turns the prompts and replies the adapters read into Beacon endpoint events, shaped
// as the browser extension's chats are once the collector writes them, and writes them as JSON
// lines.
//
// The events carry harness.collection_method "proxy" and the account the kernel names as the owner
// of the app's connection, never the daemon's own. Writing happens on a goroutine of its own, so the
// proxy's relay, which reports turns, never waits on the disk.
package emit

import (
	"encoding/json"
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
const unrecordedEvery = time.Hour

// RuntimeLog is an io.Writer that appends each Write, one event line, to the runtime log at Path,
// as the collector does: under the log's lock, rotated past RotateBytes, with the file modes of
// the log's access mode.
type RuntimeLog struct {
	Path        string
	RotateBytes int64
}

func (l RuntimeLog) Write(p []byte) (int, error) {
	if err := runtimelog.Append(l.Path, p, l.RotateBytes, runtimelog.DefaultRotateArchives); err != nil {
		return 0, err
	}
	return len(p), nil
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
	// Excerpts keeps, for each text the log cuts, the excerpts the active rules would match on.
	// Nil keeps none.
	Excerpts *obs.Excerpter
	// Now is the clock for Beacon's own events; nil is time.Now.
	Now func() time.Time
}

// Writer writes the events for the turns it is given. It is an adapter.Sink.
type Writer struct {
	out      io.Writer
	names    func(string) string
	log      *slog.Logger
	excerpts *obs.Excerpter
	now      func() time.Time
	queue    chan obs.Event
	done     chan struct{}
	seq      obs.Sequencer
	dropped  atomic.Uint64

	mu     sync.RWMutex // held to send on queue, and to close it
	closed bool

	unrecordedMu sync.Mutex
	unrecorded   map[string]time.Time // when each app and reason was last reported
}

// New starts a Writer. Close stops it.
func New(cfg Config) *Writer {
	w := &Writer{
		out: cfg.Out, names: cfg.Names, log: cfg.Logger, excerpts: cfg.Excerpts, now: cfg.Now,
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
	w.queue = make(chan obs.Event, n)
	go w.run()
	return w
}

// Prompt queues the event for a prompt.
func (w *Writer) Prompt(src adapter.Source, p adapter.Prompt) { w.enqueue(PromptEvent(src, p)) }

// Reply queues the events for a reply.
func (w *Writer) Reply(src adapter.Source, r adapter.Reply) {
	for _, ev := range ReplyEvents(src, r) {
		w.enqueue(ev)
	}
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

// Dropped is how many events were dropped because the queue was full.
func (w *Writer) Dropped() uint64 { return w.dropped.Load() }

// Close writes what is queued and stops the Writer. Events given after Close are dropped.
func (w *Writer) Close() error {
	w.mu.Lock()
	if !w.closed {
		w.closed = true
		close(w.queue)
	}
	w.mu.Unlock()
	<-w.done
	return nil
}

func (w *Writer) enqueue(ev obs.Event) {
	w.mu.RLock()
	defer w.mu.RUnlock()
	if w.closed {
		w.dropped.Add(1)
		return
	}
	select {
	case w.queue <- ev:
	default:
		if w.dropped.Add(1) == 1 {
			w.log.Warn("events are arriving faster than they can be written; dropping some")
		}
	}
}

func (w *Writer) run() {
	defer close(w.done)
	for ev := range w.queue {
		if w.names != nil && ev.User.UID != "" {
			ev.User.Name = w.names(ev.User.UID)
		}
		line, err := w.line(ev)
		if err == nil {
			_, err = w.out.Write(append(line, '\n'))
		}
		if err != nil {
			w.log.Warn("writing an event failed", "action", ev.Event.Action, "err", err)
		}
	}
}

// line is an event as the runtime log holds it: sequenced, redacted and cut to the limits, checked,
// and named by the id derived from its content. A chat app's answer keeps
// asymptoteobserve.ChatAnswerStringLimit of its text, as the collector keeps a browser chat's.
func (w *Writer) line(ev obs.Event) ([]byte, error) {
	ev.Sequence = w.seq.Next()
	opts := obs.EventSanitizeOptions{RedactSecrets: true, Excerpts: w.excerpts}
	if obs.HarnessIsChatApp(ev.Harness.Name) {
		opts.GenAIOutputLimit = obs.ChatAnswerStringLimit
	}
	ev = obs.PrepareEventForWrite(ev, obs.DefaultMaxEventBytes, opts)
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
		ev := base(src, "agent.reasoning", r.Conversation, r.Prompt, r.Model, r.Time)
		ev.GenAI.Output = &obs.GenAIOutputInfo{Messages: obs.ReasoningOutputMessages(strings.Join(r.Reasoning, "\n"))}
		out = append(out, ev)
	}
	for _, call := range r.Tools {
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
		out = append(out, ev)
	}
	ev := base(src, "agent.message", r.Conversation, r.Prompt, r.Model, r.Time)
	ev.Content = obs.AnswerMarker(src.Harness, r.Text)
	ev.GenAI.Output = &obs.GenAIOutputInfo{Messages: obs.TextOutputMessages(r.Text)}
	ev.GenAI.Response = &obs.GenAIResponseInfo{ID: r.ID, Model: r.Model}
	out = append(out, ev)
	for i := range out {
		out[i].Meeting = meetingInfo(r.Meeting)
	}
	return out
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
