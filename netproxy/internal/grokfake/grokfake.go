// Package grokfake writes Grok chat traffic the way grok.com sends it, with made-up content, for
// tests: conversation requests and their streamed JSON-object answers, and a fake server.
package grokfake

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
)

// Never is in every field of the traffic that an event must never carry.
const Never = "NEVER-RECORDED"

// Turn is one made-up prompt and its answer.
type Turn struct {
	Conversation string
	AnswerID     string
	PromptID     string // userResponse.responseId
	Question     string
	Mode         string // modeId on the request
	Model        string // model on modelResponse
	Answer       string
	Thinking     string
	FollowUp     bool // use /conversations/{id}/responses
}

// NewPath is the new-chat endpoint.
const NewPath = "/rest/app-chat/conversations/new"

// FollowUpPath is the follow-up endpoint for t.
func FollowUpPath(t Turn) string {
	return "/rest/app-chat/conversations/" + t.Conversation + "/responses"
}

// Request is the POST body that asks t's question.
func Request(t Turn) []byte {
	body := map[string]any{
		"message":               t.Question,
		"modeId":                t.Mode,
		"temporary":             true,
		"fileAttachments":       []any{},
		"imageAttachments":      []any{},
		"disableMemory":         true,
		"enableImageGeneration": false,
		"ssoToken":              Never + "-sso",
		"userId":                Never + "-user",
		"email":                 Never + "@example.com",
	}
	if t.FollowUp {
		body["responseId"] = t.PromptID
	}
	b, _ := json.Marshal(body)
	return b
}

func line(v any) string {
	b, _ := json.Marshal(v)
	return string(b) + "\n"
}

// Stream is the answer as newline-delimited JSON objects: conversation, thinking tokens, answer
// tokens, and a final modelResponse. Every frame carries Never-marked poison fields.
func Stream(t Turn) string {
	var b strings.Builder
	b.WriteString(line(map[string]any{
		"result": map[string]any{
			"conversation": map[string]any{
				"conversationId": t.Conversation,
				"title":          Never + "-title",
				"createTime":     Never,
			},
			"userResponse": map[string]any{
				"responseId": t.PromptID,
				"message":    t.Question,
				"sender":     Never,
			},
		},
	}))
	if t.Thinking != "" {
		for _, tok := range splitTokens(t.Thinking) {
			b.WriteString(line(map[string]any{
				"result": map[string]any{
					"response": map[string]any{
						"token": tok, "isThinking": true, "messageTag": "final",
						"authToken": Never + "-auth",
					},
				},
			}))
		}
	}
	for _, tok := range splitTokens(t.Answer) {
		b.WriteString(line(map[string]any{
			"result": map[string]any{
				"response": map[string]any{
					"token": tok, "isThinking": false, "messageTag": "final",
					"cookie": Never + "-cookie",
				},
			},
		}))
	}
	b.WriteString(line(map[string]any{
		"result": map[string]any{
			"response": map[string]any{
				"modelResponse": map[string]any{
					"responseId": t.AnswerID,
					"message":    t.Answer,
					"model":      t.Model,
					"email":      Never + "@example.com",
					"accountId":  Never + "-account",
				},
			},
		},
	}))
	return b.String()
}

func splitTokens(s string) []string {
	if s == "" {
		return nil
	}
	// Keep it simple: a few rune chunks so the adapter must accumulate.
	var out []string
	runes := []rune(s)
	for i := 0; i < len(runes); {
		n := 3
		if i+n > len(runes) {
			n = len(runes) - i
		}
		out = append(out, string(runes[i:i+n]))
		i += n
	}
	return out
}

// Server serves made-up turns on grok.com's chat paths.
type Server struct {
	mu     sync.Mutex
	byKey  map[string]Turn // question text → turn
	Bodies [][]byte
}

// Add registers t so a matching request returns its stream.
func (s *Server) Add(t Turn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.byKey == nil {
		s.byKey = map[string]Turn{}
	}
	s.byKey[t.Question] = t
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := readBody(r)
	s.mu.Lock()
	s.Bodies = append(s.Bodies, append([]byte(nil), body...))
	s.mu.Unlock()

	var req map[string]any
	_ = json.Unmarshal(body, &req)
	question, _ := req["message"].(string)
	s.mu.Lock()
	t, ok := s.byKey[question]
	s.mu.Unlock()
	if !ok {
		http.Error(w, fmt.Sprintf("unknown question %q", question), http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(Stream(t)))
}

func readBody(r *http.Request) ([]byte, error) {
	defer r.Body.Close()
	return io.ReadAll(r.Body)
}
