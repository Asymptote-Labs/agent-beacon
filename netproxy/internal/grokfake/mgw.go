package grokfake

import (
	"bufio"
	"bytes"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// MGWPath is the live grok.com WebSocket chat path.
const MGWPath = "/ws/mgw/"

// MGWCreate is the client response.create envelope for t (JSON text frame payload).
func MGWCreate(t Turn) []byte {
	return mgwEnv(t.Conversation, map[string]any{
		"type":     "response.create",
		"event_id": "evt_" + t.PromptID,
		"item": map[string]any{
			"type": "message",
			"role": "user",
			"x_grok": map[string]any{
				"client_message_id": t.PromptID,
				"input_chunks": []any{
					map[string]any{"text": map[string]any{"text": t.Question}},
				},
				"sso_token": Never + "-sso",
			},
		},
	})
}

// MGWServerFrames is the server envelopes for t's answer: created, optional thinking chunk,
// answer chunks, and done. Every frame carries Never-marked poison fields.
func MGWServerFrames(t Turn) [][]byte {
	out := [][]byte{
		mgwEnv(t.Conversation, map[string]any{
			"type": "response.created",
			"response": map[string]any{
				"id":     t.AnswerID,
				"x_grok": map[string]any{"model": t.Model, "account": Never + "-account"},
			},
		}),
	}
	if t.Thinking != "" {
		out = append(out, mgwEnv(t.Conversation, map[string]any{
			"type":        "response.chunk",
			"response_id": t.AnswerID,
			"chunk": map[string]any{
				"text": map[string]any{
					"text": t.Thinking, "channel": "CHANNEL_ASSISTANT_NOTETAKER_HEADER",
				},
				"secret": Never + "-chunk",
			},
		}))
	}
	for _, tok := range splitTokens(t.Answer) {
		out = append(out, mgwEnv(t.Conversation, map[string]any{
			"type":        "response.chunk",
			"response_id": t.AnswerID,
			"chunk": map[string]any{
				"text": map[string]any{
					"text": tok, "channel": "CHANNEL_ASSISTANT_RESPONSE",
				},
			},
		}))
	}
	out = append(out, mgwEnv(t.Conversation, map[string]any{
		"type": "response.done",
		"response": map[string]any{
			"id": t.AnswerID, "status": "completed",
			"email": Never + "@example.com",
		},
	}))
	return out
}

func mgwEnv(session string, event map[string]any) []byte {
	b, _ := json.Marshal(map[string]any{"session_id": session, "event": event})
	return b
}

// serveMGW upgrades r to a WebSocket and plays one turn after the client's response.create.
func (s *Server) serveMGW(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Upgrade") != "websocket" {
		http.Error(w, "not a websocket request", http.StatusBadRequest)
		return
	}
	conn, brw, err := w.(http.Hijacker).Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	fmt.Fprintf(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+
		"Sec-WebSocket-Accept: %s\r\n\r\n", wsAccept(r.Header.Get("Sec-WebSocket-Key")))

	br := brw.Reader
	var turn Turn
	var ok bool
	for {
		payload, err := readWSText(br)
		if err != nil {
			return
		}
		s.mu.Lock()
		s.Bodies = append(s.Bodies, append([]byte(nil), payload...))
		s.mu.Unlock()
		var root map[string]any
		if json.Unmarshal(payload, &root) != nil {
			continue
		}
		ev, _ := root["event"].(map[string]any)
		if ev == nil || str(ev["type"]) != "response.create" {
			continue
		}
		item, _ := ev["item"].(map[string]any)
		xg, _ := item["x_grok"].(map[string]any)
		q := inputChunkQuestion(xg)
		s.mu.Lock()
		turn, ok = s.byKey[q]
		s.mu.Unlock()
		if !ok {
			return
		}
		break
	}
	for _, payload := range MGWServerFrames(turn) {
		if _, err := conn.Write(wsFrame(true, 0x1, payload, false)); err != nil {
			return
		}
	}
	_, _ = conn.Write(wsFrame(true, 0x8, []byte{0x03, 0xe8}, false))
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == MGWPath || r.URL.Path == "/ws/mgw" {
		s.serveMGW(w, r)
		return
	}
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

func inputChunkQuestion(xg map[string]any) string {
	if xg == nil {
		return ""
	}
	chunks, _ := xg["input_chunks"].([]any)
	var b strings.Builder
	for _, c := range chunks {
		m, _ := c.(map[string]any)
		if m == nil {
			continue
		}
		switch t := m["text"].(type) {
		case string:
			b.WriteString(t)
		case map[string]any:
			if s, _ := t["text"].(string); s != "" {
				b.WriteString(s)
			}
		}
	}
	return strings.TrimSpace(b.String())
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

func wsAccept(key string) string {
	h := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	return base64.StdEncoding.EncodeToString(h[:])
}

func wsFrame(fin bool, opcode byte, payload []byte, mask bool) []byte {
	var b bytes.Buffer
	b0 := opcode
	if fin {
		b0 |= 0x80
	}
	b.WriteByte(b0)
	var m byte
	if mask {
		m = 0x80
	}
	switch n := len(payload); {
	case n <= 125:
		b.WriteByte(m | byte(n))
	case n <= 0xffff:
		b.WriteByte(m | 126)
		_ = binary.Write(&b, binary.BigEndian, uint16(n))
	default:
		b.WriteByte(m | 127)
		_ = binary.Write(&b, binary.BigEndian, uint64(n))
	}
	if !mask {
		b.Write(payload)
		return b.Bytes()
	}
	key := [4]byte{0x37, 0xfa, 0x21, 0x3d}
	b.Write(key[:])
	for i, c := range payload {
		b.WriteByte(c ^ key[i%4])
	}
	return b.Bytes()
}

func readWSText(r *bufio.Reader) ([]byte, error) {
	for {
		h := make([]byte, 2)
		if _, err := io.ReadFull(r, h); err != nil {
			return nil, err
		}
		opcode := h[0] & 0x0f
		masked := h[1]&0x80 != 0
		n := uint64(h[1] & 0x7f)
		switch n {
		case 126:
			var l uint16
			if err := binary.Read(r, binary.BigEndian, &l); err != nil {
				return nil, err
			}
			n = uint64(l)
		case 127:
			if err := binary.Read(r, binary.BigEndian, &n); err != nil {
				return nil, err
			}
		}
		var maskKey [4]byte
		if masked {
			if _, err := io.ReadFull(r, maskKey[:]); err != nil {
				return nil, err
			}
		}
		payload := make([]byte, n)
		if _, err := io.ReadFull(r, payload); err != nil {
			return nil, err
		}
		if masked {
			for i := range payload {
				payload[i] ^= maskKey[i%4]
			}
		}
		switch opcode {
		case 0x1:
			return payload, nil
		case 0x8:
			return nil, io.EOF
		case 0x9: // ping → ignore
			continue
		default:
			continue
		}
	}
}
