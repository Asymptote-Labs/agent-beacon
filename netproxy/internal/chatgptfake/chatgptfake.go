// Package chatgptfake writes ChatGPT chat traffic the way chatgpt.com sends it to a browser, with
// made-up content, for tests: send requests, delta-encoded event streams, conversation snapshots,
// and a fake chatgpt.com that serves them.
//
// The shapes follow recorded traffic; the content never does.
package chatgptfake

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
)

// Turn is one made-up exchange: a prompt and the reply it gets.
type Turn struct {
	// Conversation is the conversation's id. A turn with NewConversation set sends none and learns
	// it from the stream.
	Conversation    string
	NewConversation bool
	UserMessageID   string
	Prompt          string
	Image           bool // send an image with Prompt as its caption, possibly empty
	Model           string
	// Search, when set, has the reply run a web search with these queries first.
	Search []string
	// Thoughts are the summaries of the model's thinking, streamed in one thoughts message.
	Thoughts []string
	// AnswerID is the visible answer's message id; Answer its text, streamed in pieces.
	AnswerID string
	Answer   string
}

// SendRequest is the POST /backend-api/f/conversation body that sends t's prompt.
func SendRequest(t Turn) []byte {
	content := map[string]any{"content_type": "text", "parts": []any{t.Prompt}}
	if t.Image {
		image := map[string]any{"content_type": "image_asset_pointer", "asset_pointer": "file-service://fake-image"}
		content = map[string]any{"content_type": "multimodal_text", "parts": []any{image, t.Prompt}}
	}
	body := map[string]any{
		"action": "next",
		"messages": []any{map[string]any{
			"id":       t.UserMessageID,
			"author":   map[string]any{"role": "user"},
			"content":  content,
			"metadata": map[string]any{},
		}},
		"model":               t.Model,
		"parent_message_id":   "client-created-root",
		"supported_encodings": []any{"v1"},
		"timezone":            "America/New_York",
	}
	if !t.NewConversation {
		body["conversation_id"] = t.Conversation
	}
	b, _ := json.Marshal(body)
	return b
}

// ResumeRequest is the POST /backend-api/f/conversation/resume body for t from offset.
func ResumeRequest(t Turn, offset int) []byte {
	b, _ := json.Marshal(map[string]any{"conversation_id": t.Conversation, "offset": offset})
	return b
}

// event is one server-sent event.
func event(name string, v any) string {
	data, _ := json.Marshal(v)
	if name != "" {
		return "event: " + name + "\ndata: " + string(data) + "\n\n"
	}
	return "data: " + string(data) + "\n\n"
}

func msg(id, role, recipient, contentType string, content map[string]any, metadata map[string]any) map[string]any {
	if content == nil {
		content = map[string]any{}
	}
	content["content_type"] = contentType
	if metadata == nil {
		metadata = map[string]any{}
	}
	metadata["model_slug"] = "fake-model"
	m := map[string]any{
		"id": id, "author": map[string]any{"role": role}, "recipient": recipient,
		"content": content, "metadata": metadata, "status": "in_progress", "weight": 1.0,
	}
	return map[string]any{"message": m, "conversation_id": "", "error": nil}
}

// Stream is the whole delta-encoded event stream that answers t, as one string: the events up to
// HandoffAt, when it is set, are what the send stream carries before handing the turn off.
func Stream(t Turn) string { return strings.Join(Events(t), "") }

// Events are the events of the stream that answers t, in order.
func Events(t Turn) []string {
	var ev []string
	ev = append(ev, event("delta_encoding", "v1"))
	ev = append(ev, event("", map[string]any{"type": "resume_conversation_token", "conversation_id": t.Conversation, "token": "not-a-real-token"}))
	c := 0
	add := func(root map[string]any) {
		ev = append(ev, event("delta", map[string]any{"p": "", "o": "add", "v": root, "c": c}))
		c++
	}
	add(msg("sys-"+t.AnswerID, "system", "all", "text", map[string]any{"parts": []any{""}}, nil))
	user := msg(t.UserMessageID, "user", "all", "text", map[string]any{"parts": []any{t.Prompt}}, nil)
	add(user)
	if len(t.Search) > 0 {
		add(msg("call-"+t.AnswerID, "assistant", "web.run", "text", map[string]any{"parts": []any{""}}, nil))
		qs := make([]any, len(t.Search))
		for i, q := range t.Search {
			qs[i] = q
		}
		tool := msg("tool-"+t.AnswerID, "tool", "all", "text", map[string]any{"parts": []any{""}},
			map[string]any{"search_model_queries": map[string]any{"type": "search_model_queries", "queries": qs}})
		tool["message"].(map[string]any)["author"].(map[string]any)["name"] = "web.run"
		add(tool)
		res := msg("results-"+t.AnswerID, "tool", "all", "text", map[string]any{"parts": []any{""}},
			map[string]any{"search_result_groups": []any{map[string]any{"domain": "example.com"}}})
		res["message"].(map[string]any)["author"].(map[string]any)["name"] = "web.run"
		add(res)
	}
	if len(t.Thoughts) > 0 {
		var ths []any
		for _, s := range t.Thoughts {
			ths = append(ths, map[string]any{"summary": s, "content": "", "chunks": []any{}, "finished": true})
		}
		add(msg("thoughts-"+t.AnswerID, "assistant", "all", "thoughts", map[string]any{"thoughts": ths}, nil))
		add(msg("recap-"+t.AnswerID, "assistant", "all", "reasoning_recap", map[string]any{"content": "Thought for a few seconds"}, nil))
	}
	answer := msg(t.AnswerID, "assistant", "all", "text", nil, nil)
	answer["message"].(map[string]any)["channel"] = "final"
	add(answer)
	// The answer streams: an append that names its path, then bare values that inherit it.
	parts := split(t.Answer, 3)
	for i, p := range parts {
		if i == 0 {
			ev = append(ev, event("delta", map[string]any{"p": "/message/content/parts/0", "o": "append", "v": p}))
			continue
		}
		ev = append(ev, event("delta", map[string]any{"v": p}))
	}
	ev = append(ev, event("delta", map[string]any{"p": "", "o": "patch", "v": []any{
		map[string]any{"p": "/message/status", "o": "replace", "v": "finished_successfully"},
		map[string]any{"p": "/message/end_turn", "o": "replace", "v": true},
		map[string]any{"p": "/message/metadata", "o": "append", "v": map[string]any{"is_complete": true}},
	}}))
	ev = append(ev, event("", map[string]any{"type": "message_stream_complete", "conversation_id": t.Conversation}))
	ev = append(ev, "data: [DONE]\n\n")
	return ev
}

// Handoff is the send stream that stops after the first n events of t's stream with a
// stream_handoff, and the resume stream from that point (offset n). With offset 0 the resume
// stream replays the whole turn.
func Handoff(t Turn, n int) (send, resume string) {
	ev := Events(t)
	send = strings.Join(ev[:n], "") + event("", map[string]any{"type": "stream_handoff", "conversation_id": t.Conversation}) + "data: [DONE]\n\n"
	return send, event("delta_encoding", "v1") + strings.Join(ev[n:], "")
}

// split cuts s into n pieces.
func split(s string, n int) []string {
	if n <= 1 || len(s) < n {
		return []string{s}
	}
	var out []string
	size := len(s) / n
	for i := 0; i < n-1; i++ {
		out = append(out, s[:size])
		s = s[size:]
	}
	return append(out, s)
}

// Snapshot is the conversation as GET /backend-api/conversation/{id} returns it once t's reply is
// finished, in the ordered-list form.
func Snapshot(t Turn) []byte {
	user := msg(t.UserMessageID, "user", "all", "text", map[string]any{"parts": []any{t.Prompt}}, nil)["message"]
	answer := msg(t.AnswerID, "assistant", "all", "text", map[string]any{"parts": []any{t.Answer}}, nil)["message"].(map[string]any)
	answer["channel"] = "final"
	answer["status"] = "finished_successfully"
	answer["end_turn"] = true
	answer["create_time"] = 1.0e9
	b, _ := json.Marshal(map[string]any{
		"conversation_id": t.Conversation, "current_node": t.AnswerID,
		"messages": []any{user, answer},
	})
	return b
}

// Gzip compresses s the way chatgpt.com streams it: flushed after every event, so each piece
// decodes as it arrives.
func Gzip(s string) []byte {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	for _, ev := range strings.SplitAfter(s, "\n\n") {
		zw.Write([]byte(ev))
		zw.Flush()
	}
	zw.Close()
	return buf.Bytes()
}

// Server is a fake chatgpt.com. It answers sends and resumes with the streams of the turns added
// to it, gzip-compressed, and serves their snapshots.
type Server struct {
	mu      sync.Mutex
	turns   map[string]Turn // by user message id
	byConv  map[string]Turn
	handoff map[string]int // by conversation: hand the send stream off after this many events
}

// Add makes the server answer t's prompt. With handoffAt > 0 the send stream hands the turn off
// after that many events and the resume stream carries the rest.
func (s *Server) Add(t Turn, handoffAt int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.turns == nil {
		s.turns, s.byConv, s.handoff = map[string]Turn{}, map[string]Turn{}, map[string]int{}
	}
	s.turns[t.UserMessageID] = t
	s.byConv[t.Conversation] = t
	if handoffAt > 0 {
		s.handoff[t.Conversation] = handoffAt
	}
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var body map[string]any
	switch {
	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/conversation/resume"):
		json.NewDecoder(r.Body).Decode(&body)
		t, ok := s.byConv[fmt.Sprint(body["conversation_id"])]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, resume := Handoff(t, s.handoff[t.Conversation])
		s.stream(w, resume)
	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/conversation"):
		json.NewDecoder(r.Body).Decode(&body)
		var id string
		if msgs, ok := body["messages"].([]any); ok && len(msgs) > 0 {
			id, _ = msgs[len(msgs)-1].(map[string]any)["id"].(string)
		}
		t, ok := s.turns[id]
		if !ok {
			http.NotFound(w, r)
			return
		}
		if n := s.handoff[t.Conversation]; n > 0 {
			send, _ := Handoff(t, n)
			s.stream(w, send)
			return
		}
		s.stream(w, Stream(t))
	case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/conversation/"):
		conv := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
		t, ok := s.byConv[conv]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write(Snapshot(t))
	default:
		http.NotFound(w, r)
	}
}

func (s *Server) stream(w http.ResponseWriter, body string) {
	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Content-Encoding", "gzip")
	flusher, _ := w.(http.Flusher)
	for _, piece := range chunks(Gzip(body), 512) {
		w.Write(piece)
		if flusher != nil {
			flusher.Flush()
		}
	}
}

func chunks(b []byte, n int) [][]byte {
	var out [][]byte
	for len(b) > n {
		out = append(out, b[:n])
		b = b[n:]
	}
	return append(out, b)
}
