// Package granolafake writes Granola question traffic the way the app and stream.api.granola.ai
// send it, with made-up content, for tests: chat requests and their chunked answer streams, and a
// fake server that serves them.
//
// The shapes follow recorded traffic; the content never does. The request carries a transcript,
// a summary, notes and profiles marked "NEVER-RECORDED", which nothing may copy into an event.
package granolafake

import (
	"encoding/json"
	"net/http"
	"strings"
	"sync"
)

// Never is in every field of a request that an event must never carry.
const Never = "NEVER-RECORDED"

// Turn is one made-up question about a meeting and its answer.
type Turn struct {
	Thread       string
	AnswerID     string
	Earlier      []string // questions asked before, in the same thread
	Question     string
	Model        string
	DocumentID   string
	Title        string
	Date, Time   string
	Participants string
	Reasoning    string
	Answer       string
	AnswerModel  string
}

// Request is the POST /v1/chat-with-documents body that asks t's question.
func Request(t Turn) []byte {
	var history []any
	for i, q := range append(append([]string{}, t.Earlier...), t.Question) {
		m := map[string]any{"role": "USER", "text": q, "messageContext": nil}
		if i == 0 {
			m["messageContext"] = map[string]any{"mode": "default", "includeTranscripts": true, "additionalContext": Never}
		}
		history = append(history, m)
	}
	body := map[string]any{
		"thread_id":            t.Thread,
		"assistant_message_id": t.AnswerID,
		"thread_creation":      map[string]any{"creation_platform": "macos", "grouping_key": "meeting:" + t.DocumentID},
		"chat_history":         history,
		"document_ids":         []any{t.DocumentID},
		"chat_context":         "meeting",
		"exclude_transcripts":  false,
		"transcripts":          true,
		"num_total_documents":  1,
		"user_timezone":        "America/New_York",
		"prompt_config": map[string]any{
			"model": t.Model,
			"input_values": map[string]any{
				"transcript":             "Speaker 1: " + Never + " transcript line",
				"transcript_labels":      "Me, Them",
				"notes":                  Never + " private notes",
				"urls":                   "https://example.com/" + Never,
				"viewer_name":            "Pat",
				"viewer_bio":             Never + " bio",
				"viewer_company":         "Example Co",
				"my_name":                "Pat",
				"my_bio":                 Never + " bio",
				"their_bio":              Never + " bio",
				"my_colleagues":          Never + " colleagues",
				"external_attendees":     Never + " attendees",
				"external_companies":     Never + " companies",
				"latest_meeting_summary": Never + " summary",
				"user_dictionary":        Never,
				"document_id":            t.DocumentID,
				"calendar_event_title":   t.Title,
				"date":                   t.Date,
				"time":                   t.Time,
				"todays_date":            "Dec 9, 2026",
				"participants":           t.Participants,
				"transcript_length":      1200,
			},
		},
	}
	b, _ := json.Marshal(body)
	return b
}

func object(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// Stream is the answer's stream: an opening output_delta, the answer appended in pieces, a closing
// output_delta and stream_completed, each followed by the boundary.
func Stream(t Turn) string {
	const boundary = "-----CHUNK_BOUNDARY-----"
	var parts []string
	parts = append(parts, object(map[string]any{"type": "output_delta", "index": 0, "output": map[string]any{"type": "text_with_citations", "plain_text": "", "response_lines": []any{}}}))
	text := ""
	for i, w := range strings.SplitAfter(t.Answer, " ") {
		text += w
		parts = append(parts, object(map[string]any{"type": "output_append", "index": i + 1, "text": w, "linesFrom": 0,
			"lines": []any{map[string]any{"answer_text": text, "line_index": 0, "citations": []any{}}}}))
	}
	parts = append(parts, object(map[string]any{"type": "output_delta", "index": 99, "output": map[string]any{"type": "text_with_citations", "plain_text": t.Answer,
		"response_lines": []any{map[string]any{"answer_text": t.Answer, "line_index": 0, "citations": []any{}}}}}))
	parts = append(parts, object(map[string]any{"type": "stream_completed", "contentType": "text_with_citations", "responseText": t.Answer,
		"reasoning": map[string]any{"text": t.Reasoning}, "response": map[string]any{"response_lines": []any{map[string]any{"answer_text": t.Answer, "citations": nil}}},
		"toolCalls": []any{}, "metadata": map[string]any{"finishReason": "stop", "model": t.AnswerModel}}))
	return strings.Join(parts, boundary) + boundary
}

// Server is a fake stream.api.granola.ai answering the questions of the turns added to it.
type Server struct {
	mu    sync.Mutex
	turns map[string]Turn // by answer id
	// Bodies are the request bodies it received, in order.
	Bodies [][]byte
}

// Add makes the server answer t.
func (s *Server) Add(t Turn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.turns == nil {
		s.turns = map[string]Turn{}
	}
	s.turns[t.AnswerID] = t
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.URL.Path != "/v1/chat-with-documents" {
		http.NotFound(w, r)
		return
	}
	var body map[string]any
	raw, _ := readAll(r)
	json.Unmarshal(raw, &body)
	s.mu.Lock()
	s.Bodies = append(s.Bodies, raw)
	t, ok := s.turns[body["assistant_message_id"].(string)]
	s.mu.Unlock()
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	flusher, _ := w.(http.Flusher)
	stream := Stream(t)
	for len(stream) > 0 {
		n := min(97, len(stream))
		w.Write([]byte(stream[:n]))
		stream = stream[n:]
		if flusher != nil {
			flusher.Flush()
		}
	}
}

func readAll(r *http.Request) ([]byte, error) {
	var b strings.Builder
	buf := make([]byte, 32<<10)
	for {
		n, err := r.Body.Read(buf)
		b.Write(buf[:n])
		if err != nil {
			return []byte(b.String()), nil
		}
	}
}
