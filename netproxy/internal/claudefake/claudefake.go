// Package claudefake writes Claude chat traffic the way claude.ai sends it, with made-up content,
// for tests: PerformAction requests, StreamTimeline streams, and a fake claude.ai that serves them.
//
// The shapes follow recorded traffic (field numbers as in adapter/claude); the content never does.
package claudefake

import (
	"encoding/binary"
	"io"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/asymptote-labs/agent-beacon/netproxy/internal/wiretest"
	"github.com/asymptote-labs/agent-beacon/netproxy/wire"
)

// Turn is one made-up exchange: a prompt and the reply it gets.
type Turn struct {
	Conversation string
	PromptID     string
	ReplyID      string
	Prompt       string
	// Model is sent with the prompt when set; the timeline always names ConversationModel.
	Model             string
	ConversationModel string
	// Reasoning is the summaries of one thinking block, streamed one by one.
	Reasoning []string
	Tools     []Tool
	// Answer is the reply's text blocks, each streamed in two parts.
	Answer []string
}

// Tool is a tool the reply uses.
type Tool struct {
	ID    string
	Name  string
	Title string // the display name; an MCP tool's full name
	Input string
}

type msg = wiretest.Msg

// SendAction is the PerformAction request body that sends t's prompt.
func SendAction(t Turn) []byte {
	send := msg{}.Text(1, t.PromptID).Text(2, t.ReplyID).Text(3, t.Prompt).Text(12, "America/New_York")
	if t.Model != "" {
		send = send.Msg(7, msg{}.Text(2, t.Model))
	}
	ctx := msg{}.Msg(1, msg{}.Text(1, "sess_test").Varint(2, 1)).Text(2, t.Conversation).Varint(3, 3).Text(14, "en-US")
	return msg{}.Msg(1, ctx).Msg(2, send)
}

// SettingsAction is the PerformAction request body that sets a new conversation's model, which the
// app sends before the first prompt.
func SettingsAction(conversation, model string) []byte {
	return msg{}.Msg(1, msg{}.Text(2, conversation).Varint(3, 3)).
		Msg(15, msg{}.Msg(1, msg{}.Msg(7, msg{}.Text(2, model)).Text(12, "America/New_York")))
}

func message(id, conv string, sender uint64, parent string, complete bool) msg {
	m := msg{}.Text(1, id).Text(2, conv).Varint(3, sender).Msg(9, msg{}.Varint(1, 1796752497).Varint(2, 670809000))
	if parent != "" {
		m = m.Text(11, parent)
	}
	if complete {
		m = m.Varint(6, 1).Varint(7, 1)
	}
	return m
}

func group(id, message string, kind uint64) msg {
	return msg{}.Text(1, id).Text(2, message).Varint(4, kind).Varint(6, 1)
}

func textBlock(id, group, text string, final bool) msg {
	status := uint64(1)
	if final {
		status = 3
	}
	return msg{}.Text(1, id).Text(2, group).Varint(4, 1).Text(9, text).Msg(10, msg{}.Varint(1, 2)).Varint(24, status)
}

func thinkingBlock(id, group string, summaries []string) msg {
	b := msg{}.Text(1, id).Text(2, group).Text(5, "Thinking...").Msg(10, msg{}.Varint(1, 1))
	for _, s := range summaries {
		b = b.Msg(12, msg{}.Text(1, s))
	}
	return b
}

func toolBlock(id, group string, t Tool, withInput bool) msg {
	b := msg{}.Text(1, id).Text(2, group).Text(5, "Using a tool").Text(15, t.Title)
	if withInput {
		b = b.Text(16, t.Input)
	}
	return b.Text(40, t.Name).Text(41, t.ID).Text(75, t.Name)
}

// Timeline is the messages StreamTimeline sends for t: the conversation, the prompt's message
// (which the adapter must not take for a prompt), the reply's groups and blocks as they stream,
// with heartbeats among them, and the reply's completion. Blocks are sent again whole as they
// change, as the server does.
func Timeline(t Turn) [][]byte {
	seq := uint64(0)
	frame := func(field int, body msg) []byte {
		seq++
		return msg{}.Msg(1, msg{}.Msg(10, msg{}.Text(1, strconv.FormatUint(seq, 10)+"-0")).Msg(field, body)).
			Msg(4, msg{}.Varint(1, seq))
	}
	snap := func(parts ...func(msg) msg) []byte {
		s := msg{}
		for _, p := range parts {
			s = p(s)
		}
		return frame(1, s)
	}
	conv := func(s msg) msg {
		return s.Msg(2, msg{}.Text(1, t.Conversation).Msg(6, msg{}.Text(2, t.ConversationModel)))
	}
	reply := func(complete bool) func(msg) msg {
		return func(s msg) msg { return s.Msg(3, message(t.ReplyID, t.Conversation, 2, t.PromptID, complete)) }
	}
	heartbeat := msg{}.Msg(1, msg{}.Msg(6, msg{}.Varint(1, 5)))

	out := [][]byte{heartbeat, snap(conv)}
	out = append(out, snap(func(s msg) msg {
		return s.Msg(3, message(t.PromptID, t.Conversation, 1, "", true)).
			Msg(4, group("dgrp_prompt", t.PromptID, 1)).
			Msg(5, textBlock("cblk_prompt", "dgrp_prompt", t.Prompt, true))
	}))
	out = append(out, snap(reply(false), func(s msg) msg {
		return s.Msg(4, group("dgrp_think", t.ReplyID, 2)).Msg(5, thinkingBlock("cblk_think", "dgrp_think", nil))
	}))
	for _, r := range t.Reasoning {
		out = append(out, frame(2, msg{}.Text(1, "cblk_think").Msg(6, msg{}.Text(1, r))))
	}
	out = append(out, heartbeat)
	out = append(out, snap(func(s msg) msg { return s.Msg(5, thinkingBlock("cblk_think", "dgrp_think", t.Reasoning)) }))
	for i, tool := range t.Tools {
		g, b := "dgrp_tool"+strconv.Itoa(i), "cblk_tool"+strconv.Itoa(i)
		out = append(out, snap(func(s msg) msg { return s.Msg(4, group(g, t.ReplyID, 2)).Msg(5, toolBlock(b, g, tool, false)) }))
		out = append(out, snap(func(s msg) msg { return s.Msg(5, toolBlock(b, g, tool, true)) }))
	}
	for i, text := range t.Answer {
		g, b := "dgrp_text"+strconv.Itoa(i), "cblk_text"+strconv.Itoa(i)
		half := len(text) / 2
		out = append(out, snap(func(s msg) msg { return s.Msg(4, group(g, t.ReplyID, 1)).Msg(5, textBlock(b, g, text[:half], false)) }))
		out = append(out, frame(2, msg{}.Text(1, b).Text(2, text[half:])))
		out = append(out, snap(func(s msg) msg { return s.Msg(5, textBlock(b, g, text, true)) }))
	}
	out = append(out, snap(reply(true)))
	// The server sends the finished reply's snapshot again on a later frame; it must not count twice.
	out = append(out, snap(reply(true)))
	return out
}

// Stream frames messages as a StreamTimeline response body: one gzip-compressed envelope each,
// then the end-of-stream message, as raw envelopes or, with events set, as base64 server-sent
// events (what a browser asking for "text/event-stream;frames=base64" gets).
func Stream(msgs [][]byte, events bool) []byte {
	var out []byte
	for _, m := range msgs {
		out = append(out, Frame(m, events)...)
	}
	return append(out, End(events)...)
}

// Frame is one message of a StreamTimeline response body.
func Frame(m []byte, events bool) []byte {
	return framed(wiretest.Envelope(m, true, false), events)
}

// End is the end-of-stream message of a StreamTimeline response body.
func End(events bool) []byte {
	return framed(wiretest.Envelope([]byte(`{"metadata":{"Stream-Close-Reason":["cadence"]}}`), false, true), events)
}

func framed(env []byte, events bool) []byte {
	if events {
		return wiretest.Event(env)
	}
	return env
}

// Heartbeat is the message the server sends when there is nothing new.
func Heartbeat() []byte { return msg{}.Msg(1, msg{}.Msg(6, msg{}.Varint(1, 1))) }

// StreamRequest is a StreamTimeline request body for a conversation.
func StreamRequest(conversation string) []byte {
	return wiretest.Envelope(msg{}.Text(1, conversation).Varint(3, 1).Text(5, "en-US"), false, false)
}

// Server is a fake claude.ai. PerformAction answers each send as claude.ai does; StreamTimeline
// streams, for each send made on its conversation while it is open, the Turn registered for that
// prompt, one message at a time.
type Server struct {
	// Events makes StreamTimeline answer with base64 server-sent events, as to a browser.
	Events bool

	mu      sync.Mutex
	turns   map[string]Turn // by prompt id
	streams map[string]chan Turn
	actions [][]byte
}

// Add registers the turn the server streams when t's prompt is sent.
func (s *Server) Add(t Turn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.turns == nil {
		s.turns = map[string]Turn{}
	}
	s.turns[t.PromptID] = t
}

// Actions returns the PerformAction bodies the server received.
func (s *Server) Actions() [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([][]byte(nil), s.actions...)
}

func (s *Server) stream(conv string) chan Turn {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.streams == nil {
		s.streams = map[string]chan Turn{}
	}
	ch, ok := s.streams[conv]
	if !ok {
		ch = make(chan Turn, 8)
		s.streams[conv] = ch
	}
	return ch
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	switch r.URL.Path {
	case "/claudeai-rpc/anthropic.bard.api.v1alpha.ConversationService/PerformAction":
		s.mu.Lock()
		s.actions = append(s.actions, body)
		s.mu.Unlock()
		m := wire.Message(body)
		if send := m.Get(2); send != nil {
			s.mu.Lock()
			t, ok := s.turns[send.Text(1)]
			s.mu.Unlock()
			if ok {
				s.stream(m.Get(1).Text(2)) <- t
			}
		}
		w.Header().Set("Content-Type", "application/proto")
		_, _ = w.Write(msg{}.Varint(6, uint64(time.Now().UnixMilli())))
	case "/claudeai-rpc/anthropic.bard.api.v1alpha.ConversationService/StreamTimeline":
		conv := ""
		if len(body) >= 5 {
			if n := binary.BigEndian.Uint32(body[1:5]); int(n) <= len(body)-5 {
				conv = wire.Message(body[5 : 5+n]).Text(1)
			}
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Connect-Content-Encoding", "gzip")
		flusher, _ := w.(http.Flusher)
		write := func(b []byte) {
			_, _ = w.Write(b)
			if flusher != nil {
				flusher.Flush()
			}
		}
		turns := s.stream(conv)
		// A heartbeat at once, so the app sees the stream open before it sends.
		write(Frame(Heartbeat(), s.Events))
		select {
		case t := <-turns:
			for _, m := range Timeline(t) {
				write(Frame(m, s.Events))
			}
		case <-r.Context().Done():
			return
		case <-time.After(10 * time.Second):
		}
		write(End(s.Events))
	default:
		http.NotFound(w, r)
	}
}
