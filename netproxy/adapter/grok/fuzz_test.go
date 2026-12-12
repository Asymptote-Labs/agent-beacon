package grok

import (
	"encoding/json"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/netproxy/internal/grokfake"
	"github.com/asymptote-labs/agent-beacon/netproxy/proxy"
)

func mgwEnvelope(sessionID string, event map[string]any) []byte {
	b, _ := json.Marshal(map[string]any{"session_id": sessionID, "event": event})
	return b
}

// Whatever an MGW WebSocket frame carries, reading it must not panic or hang.
func FuzzMGW(f *testing.F) {
	f.Add(mgwEnvelope("c1", map[string]any{
		"type": "session.created",
		"session": map[string]any{
			"model": "fast", "x_grok": map[string]any{"conversation_id": "c1"},
		},
	}))
	f.Add(mgwEnvelope("c1", map[string]any{
		"type": "response.create", "event_id": "evt_1",
		"item": map[string]any{
			"type": "message", "role": "user",
			"x_grok": map[string]any{
				"client_message_id": "m1",
				"input_chunks": []any{
					map[string]any{"text": map[string]any{"text": "ping"}},
				},
			},
		},
	}))
	f.Add(mgwEnvelope("c1", map[string]any{
		"type":     "response.created",
		"response": map[string]any{"id": "ans-1", "x_grok": map[string]any{"model": "grok-4"}},
	}))
	f.Add(mgwEnvelope("c1", map[string]any{
		"type": "response.chunk", "response_id": "ans-1",
		"chunk": map[string]any{
			"text": map[string]any{"text": "pong", "channel": "CHANNEL_ASSISTANT_RESPONSE"},
		},
	}))
	f.Add(mgwEnvelope("c1", map[string]any{
		"type":     "response.done",
		"response": map[string]any{"id": "ans-1", "status": "completed"},
	}))
	f.Add([]byte(`{`))
	f.Add([]byte(`{"session_id":"c","event":{"type":"response.create","item":{"role":"user"}}}`))
	f.Add([]byte("\x00\x01\xff not json"))
	f.Add([]byte(`{"session_id":"` + string(make([]byte, 4096)) + `","event":{"type":"ping"}}`))

	f.Fuzz(func(t *testing.T, frame []byte) {
		a := New(Config{Sink: &sink{}})
		flow := a.Open(&proxy.Exchange{
			ID: 1, Host: Host,
			Peer:    proxy.Peer{UID: "501"},
			Request: &http.Request{Method: http.MethodGet, URL: &url.URL{Path: mgwPath}},
		})
		if flow == nil {
			t.Fatal("Open returned nil")
		}
		done := make(chan struct{})
		go func() {
			flow.Message(proxy.WSMessage{FromClient: true, Text: true, Data: frame})
			for i := 0; i < len(frame); i += 17 {
				end := i + 17
				if end > len(frame) {
					end = len(frame)
				}
				flow.Message(proxy.WSMessage{FromClient: false, Text: true, Data: frame[i:end]})
			}
			flow.Close(nil)
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("MGW Message hung")
		}
	})
}

// Whatever a REST prompt or its answer stream carries, reading them must not panic or hang.
func FuzzREST(f *testing.F) {
	turn := grokfake.Turn{
		Conversation: "fuzz-c", AnswerID: "fuzz-a", PromptID: "fuzz-p",
		Question: "hi", Mode: "fast", Model: "grok-4", Answer: "hello", Thinking: "t",
	}
	f.Add(grokfake.Request(turn), []byte(grokfake.Stream(turn)))
	f.Add([]byte(`{"message":"x"}`), []byte(`{"result":{"response":{"token":"y"}}}`+"\n"))
	f.Add([]byte(`{`), []byte(`[`))
	f.Add([]byte(`{"message":"`+string(make([]byte, 2048))+`"}`), []byte("{}\n{}\n"))

	f.Fuzz(func(t *testing.T, req, body []byte) {
		a := New(Config{Sink: &sink{}})
		x := exchange(grokfake.NewPath, req, proxy.Peer{UID: "501"})
		gate, ok := a.Open(x).(proxy.Gate)
		if !ok {
			t.Fatal("REST Open is not a Gate")
		}
		done := make(chan struct{})
		go func() {
			_ = gate.Check(req)
			gate.Response(&http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}})
			for i := 0; i < len(body); i += 11 {
				end := i + 11
				if end > len(body) {
					end = len(body)
				}
				gate.ResponseBody(body[i:end])
			}
			gate.Close(nil)
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("REST Gate hung")
		}
	})
}
