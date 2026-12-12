// Package perplexityfake writes Perplexity question traffic the way www.perplexity.ai sends it, with
// made-up content, for tests: ask requests and their server-sent answer streams, and a fake server
// that serves them.
//
// The shapes follow recorded traffic and the browser extension's fixtures; the content never does.
// Every request and message carries fields an event must never hold, marked "NEVER-RECORDED".
package perplexityfake

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
)

// Never is in every field of the traffic that an event must never carry.
const Never = "NEVER-RECORDED"

// Turn is one made-up question and its answer.
type Turn struct {
	Thread     string // context_uuid
	AnswerID   string // backend_uuid
	FrontendID string // frontend_uuid, the id the page gives the question
	Question   string
	Model      string // model_preference
	Answered   string // display_model
	Queries    []string
	Answer     string
	FollowUpOf string // last_backend_uuid, for a follow-up
}

// Request is the POST /rest/sse/perplexity_ask body that asks t's question.
func Request(t Turn) []byte {
	params := map[string]any{
		"attachments":             []any{"https://example.com/" + Never + ".pdf"},
		"language":                "en-US",
		"timezone":                "America/New_York",
		"search_focus":            "internet",
		"sources":                 []any{"web"},
		"frontend_uuid":           t.FrontendID,
		"mode":                    "copilot",
		"model_preference":        t.Model,
		"frontend_context_uuid":   "frontend-context-" + Never,
		"prompt_source":           "user",
		"query_source":            "home",
		"client_coordinates":      map[string]any{"latitude": Never, "longitude": Never},
		"read_write_token":        Never + "-token",
		"visitor_id":              Never + "-visitor",
		"browser_history_summary": []any{Never + " history"},
		"dsl_query":               t.Question,
		"version":                 "2.18",
	}
	if t.FollowUpOf != "" {
		params["last_backend_uuid"] = t.FollowUpOf
		params["query_source"] = "followup"
	}
	b, _ := json.Marshal(map[string]any{"params": params, "query_str": t.Question})
	return b
}

// meta is what every message of the stream repeats.
func meta(t Turn) map[string]any {
	return map[string]any{
		"backend_uuid": t.AnswerID, "context_uuid": t.Thread, "uuid": t.FrontendID,
		"frontend_uuid": t.FrontendID, "frontend_context_uuid": "frontend-context-" + Never,
		"display_model": t.Answered, "user_selected_model": t.Model, "mode": "CONCISE",
		"query_str": t.Question, "read_write_token": Never + "-token", "thread_url_slug": "slug-" + t.AnswerID,
		"cursor": Never + "-cursor", "rum_session_id": Never + "-rum", "attachments": []any{},
		"telemetry_data": map[string]any{"country": Never, "region": Never},
	}
}

func message(t Turn, status string, final bool, blocks ...any) string {
	m := meta(t)
	m["blocks"] = blocks
	m["status"] = status
	m["final_sse_message"] = final
	b, _ := json.Marshal(m)
	return "event: message\r\ndata: " + string(b) + "\r\n\r\n"
}

func diff(usage, field string, patches ...map[string]any) map[string]any {
	ps := make([]any, len(patches))
	for i, p := range patches {
		ps[i] = p
	}
	return map[string]any{"intended_usage": usage, "diff_block": map[string]any{"field": field, "patches": ps}}
}

// Stream is the answer's event stream: the workflow with its search step, the sources as a
// web_results document, the answer's text added in chunks by JSON Patch, the text set whole at the
// end, a final message repeating the whole workflow, and end_of_stream.
func Stream(t Turn) string {
	var b strings.Builder
	search := map[string]any{
		"status": "WORKFLOW_COMPLETED", "title": "Searching the web", "tool_name": "search_web",
		"items": []any{map[string]any{"id": "search:item:0", "type": "WORKFLOW_ITEM_QUERIES",
			"payload": map[string]any{"queries_payload": map[string]any{"queries": t.Queries}}}},
	}
	steps := []any{}
	if len(t.Queries) > 0 {
		steps = append(steps, search)
	}
	b.WriteString(message(t, "PENDING", false,
		map[string]any{"intended_usage": "workflow_root", "workflow_block": map[string]any{"version": "1.0", "status": "WORKFLOW_EXECUTING_STEPS", "steps": steps}},
		map[string]any{"intended_usage": "pending_followups", "pending_followups_block": map[string]any{"followups": []any{}}},
	))
	if len(t.Queries) > 0 {
		b.WriteString(message(t, "PENDING", false,
			diff("workflow_root", "workflow_block", map[string]any{"op": "add", "path": "/steps/0/items/1", "value": map[string]any{
				"id": "search:item:0", "type": "WORKFLOW_ITEM_SOURCES",
				"payload": map[string]any{"sources_payload": map[string]any{"sources": []any{map[string]any{"name": "Example", "url": "https://example.com/source"}}}},
			}}),
			diff("web_results", "web_result_block", map[string]any{"op": "replace", "path": "", "value": map[string]any{
				"progress": "IN_PROGRESS", "web_results": []any{map[string]any{"name": "Example", "url": "https://example.com/source", "snippet": "made up"}},
			}}),
		))
	}
	textStep := len(steps)
	words := strings.SplitAfter(t.Answer, " ")
	first := ""
	if len(words) > 0 {
		first = words[0]
	}
	b.WriteString(message(t, "PENDING", false, diff("workflow_root", "workflow_block",
		map[string]any{"op": "add", "path": fmt.Sprintf("/steps/%d", textStep), "value": map[string]any{
			"status": "WORKFLOW_PENDING", "items": []any{map[string]any{"id": "text-item", "type": "WORKFLOW_ITEM_TEXT",
				"payload": map[string]any{"text_payload": map[string]any{"text": "", "chunks": []any{first}, "is_streaming": true}}}},
		}})))
	for i, w := range words[1:] {
		b.WriteString(message(t, "PENDING", false, diff("workflow_root", "workflow_block",
			map[string]any{"op": "add", "path": fmt.Sprintf("/steps/%d/items/0/payload/text_payload/chunks/%d", textStep, i+1), "value": w})))
	}
	b.WriteString(message(t, "PENDING", false, diff("workflow_root", "workflow_block",
		map[string]any{"op": "replace", "path": fmt.Sprintf("/steps/%d/items/0/payload/text_payload/text", textStep), "value": t.Answer},
		map[string]any{"op": "replace", "path": fmt.Sprintf("/steps/%d/items/0/payload/text_payload/is_streaming", textStep), "value": false},
		map[string]any{"op": "replace", "path": "/status", "value": "WORKFLOW_COMPLETED"},
	)))
	finalSteps := append([]any{}, steps...)
	finalSteps = append(finalSteps, map[string]any{"status": "WORKFLOW_COMPLETED", "items": []any{map[string]any{"id": "text-item", "type": "WORKFLOW_ITEM_TEXT",
		"payload": map[string]any{"text_payload": map[string]any{"text": t.Answer, "chunks": []any{}, "is_streaming": false}}}}})
	b.WriteString(message(t, "COMPLETED", true,
		map[string]any{"intended_usage": "workflow_root", "workflow_block": map[string]any{"version": "1.0", "status": "WORKFLOW_COMPLETED", "steps": finalSteps}},
	))
	b.WriteString("event: end_of_stream\r\ndata: {}\r\n\r\n")
	return b.String()
}

// Server is a fake www.perplexity.ai answering the questions of the turns added to it.
type Server struct {
	mu    sync.Mutex
	turns map[string]Turn // by frontend id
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
	s.turns[t.FrontendID] = t
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.URL.Path != "/rest/sse/perplexity_ask" {
		http.NotFound(w, r)
		return
	}
	var raw strings.Builder
	buf := make([]byte, 32<<10)
	for {
		n, err := r.Body.Read(buf)
		raw.Write(buf[:n])
		if err != nil {
			break
		}
	}
	var body struct {
		Params struct {
			FrontendUUID string `json:"frontend_uuid"`
		} `json:"params"`
	}
	json.Unmarshal([]byte(raw.String()), &body)
	s.mu.Lock()
	s.Bodies = append(s.Bodies, []byte(raw.String()))
	t, ok := s.turns[body.Params.FrontendUUID]
	s.mu.Unlock()
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	flusher, _ := w.(http.Flusher)
	stream := Stream(t)
	for len(stream) > 0 {
		n := min(211, len(stream))
		w.Write([]byte(stream[:n]))
		stream = stream[n:]
		if flusher != nil {
			flusher.Flush()
		}
	}
}
