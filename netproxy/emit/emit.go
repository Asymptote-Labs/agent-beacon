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
)

// answerLimit is how much of an answer an event keeps: 16 KB, as the collector keeps for a browser
// chat answer, since the answer is what a chat event is about.
const answerLimit = 16 * 1024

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
}

// Writer writes the events for the turns it is given. It is an adapter.Sink.
type Writer struct {
	out     io.Writer
	names   func(string) string
	log     *slog.Logger
	queue   chan obs.Event
	done    chan struct{}
	seq     obs.Sequencer
	dropped atomic.Uint64

	mu     sync.RWMutex // held to send on queue, and to close it
	closed bool
}

// New starts a Writer. Close stops it.
func New(cfg Config) *Writer {
	w := &Writer{out: cfg.Out, names: cfg.Names, log: cfg.Logger, done: make(chan struct{})}
	if w.log == nil {
		w.log = slog.New(slog.DiscardHandler)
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
// and named by the id derived from its content.
func (w *Writer) line(ev obs.Event) ([]byte, error) {
	ev.Sequence = w.seq.Next()
	ev = obs.SanitizeEventWith(ev, obs.DefaultMaxEventBytes, obs.EventSanitizeOptions{RedactSecrets: true, GenAIOutputLimit: answerLimit})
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
	ev := base(src, "prompt.submitted", "prompt", p.Conversation, p.ID, p.Model, p.Time)
	text := strings.TrimSpace(p.Text)
	ev.Prompt.Text = text
	ev.Content = obs.RetainedContent(text, obs.DefaultStringLimit)
	ev.GenAI.Input = &obs.GenAIInputInfo{Messages: obs.TextInputMessages(text)}
	return ev
}

// ReplyEvents are the events for a finished reply, in order: what the app showed of the model's
// reasoning, one tool.invoked per tool the model used, then the answer.
func ReplyEvents(src adapter.Source, r adapter.Reply) []obs.Event {
	var out []obs.Event
	if len(r.Reasoning) > 0 {
		ev := base(src, "agent.reasoning", "session", r.Conversation, r.Prompt, r.Model, r.Time)
		ev.GenAI.Output = &obs.GenAIOutputInfo{Messages: obs.ReasoningOutputMessages(strings.Join(r.Reasoning, "\n"))}
		out = append(out, ev)
	}
	for _, call := range r.Tools {
		ev := base(src, "tool.invoked", "tool", r.Conversation, r.Prompt, r.Model, r.Time)
		ev.Message += " " + call.Name
		ev.Tool = &obs.ToolInfo{Name: call.Name}
		ev.GenAI.Tool = &obs.GenAIToolInfo{Name: call.Name, Call: &obs.GenAIToolCallInfo{ID: call.ID}}
		if call.Input != "" {
			ev.GenAI.Tool.Call.Arguments = call.Input
		}
		out = append(out, ev)
	}
	ev := base(src, "agent.response.completed", "agent", r.Conversation, r.Prompt, r.Model, r.Time)
	ev.GenAI.Output = &obs.GenAIOutputInfo{Messages: obs.TextOutputMessages(r.Text)}
	ev.GenAI.Response = &obs.GenAIResponseInfo{ID: r.ID, Model: r.Model}
	return append(out, ev)
}

// base is what every event of a turn carries.
func base(src adapter.Source, action, category, conversation, promptID, model string, t time.Time) obs.Event {
	ev := obs.NewEvent(obs.NewEventOptions{
		Action:   action,
		Category: category,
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
	proxyRaw := map[string]interface{}{"host": src.Host}
	if src.Peer.PID > 0 {
		proxyRaw["pid"] = src.Peer.PID
	}
	ev.Raw = map[string]interface{}{"proxy": proxyRaw}
	return ev
}
