// Package geminifake writes Gemini web traffic the way gemini.google.com and its WebChannel send it,
// with made-up content, for tests: processSession uplinks and downlinks (base64 protobuf messages in
// length-prefixed frames), StreamGenerate requests and answers (JSPB rows), and a fake server for
// both.
//
// The shapes follow recorded traffic; the content never does. Fields an event must never hold (the
// anti-abuse token, the model header, the location) carry "NEVER-RECORDED" or ModelHeader.
package geminifake

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"unicode/utf16"
)

// Never is in every field an event must never carry.
const Never = "NEVER-RECORDED"

// ModelHeader is the 16-hex model header the client sends and the answer repeats. The adapter never
// guesses a model from it.
const ModelHeader = "0123456789abcdef"

// Turn is one made-up prompt and its answer.
type Turn struct {
	Conversation string // c_..., empty in the request for a new chat
	Continues    bool   // the turn continues Conversation, so the request names it
	Response     string // r_...
	Candidate    string // rc_...
	Prompt       string
	Answer       string
	Model        string
}

// ---- protobuf, without a schema ----

type field struct {
	num  int
	v    uint64
	b    []byte
	isV  bool
	kids []field
}

func vf(num int, v uint64) field      { return field{num: num, v: v, isV: true} }
func sf(num int, s string) field      { return field{num: num, b: []byte(s)} }
func mf(num int, kids ...field) field { return field{num: num, kids: kids} }
func uvarint(b []byte, v uint64) []byte {
	for v >= 0x80 {
		b = append(b, byte(v)|0x80)
		v >>= 7
	}
	return append(b, byte(v))
}

func encode(fields ...field) []byte {
	var out []byte
	for _, f := range fields {
		if f.isV {
			out = uvarint(out, uint64(f.num)<<3)
			out = uvarint(out, f.v)
			continue
		}
		data := f.b
		if f.kids != nil {
			data = encode(f.kids...)
		}
		out = uvarint(out, uint64(f.num)<<3|2)
		out = uvarint(out, uint64(len(data)))
		out = append(out, data...)
	}
	return out
}

func b64(fields ...field) string { return base64.StdEncoding.EncodeToString(encode(fields...)) }

// ---- processSession ----

// ConfigBody is the uplink that configures t's turn: the client's settings, its anti-abuse token,
// and the conversation it continues.
func ConfigBody(t Turn) string {
	inner := []field{
		mf(1, sf(1, ""), vf(2, 0)), mf(2, sf(1, "en-US")),
		sf(4, "!"+Never+"-token"), sf(5, Never+"-nonce"), vf(8, 1), sf(60, "00000000-0000-4000-8000-0000000000f1"),
	}
	if t.Continues {
		inner = append(inner, mf(72, sf(1, t.Conversation), sf(8, Never+"-context")))
	}
	msg := b64(mf(1,
		mf(1, vf(1, 1), sf(2, ModelHeader), sf(3, "en-US"), sf(4, "00000000-0000-4000-8000-0000000000f1")),
		vf(2, 0),
		mf(8, mf(5, mf(1, inner...), vf(4, 1))),
	))
	return "count=1&ofs=0&req0___data__=" + url.QueryEscape(msg)
}

// PromptBody is the uplink that sends t's prompt.
func PromptBody(t Turn) string {
	return "count=1&ofs=1&req0___data__=" + url.QueryEscape(b64(mf(2, vf(1, 1), mf(9, sf(1, t.Prompt)))))
}

// AckBody is the uplink a client sends once the answer is in.
func AckBody() string { return "count=1&ofs=2&req0___data__=" + url.QueryEscape(b64(mf(4, vf(1, 1)))) }

func units(s string) int { return len(utf16.Encode([]rune(s))) }

// downFrame is one downlink frame: its JSON's length in UTF-16 units, a newline, the JSON.
func downFrame(aid int, value string) string {
	b, _ := json.Marshal([]any{[]any{aid, []any{value}}})
	return fmt.Sprintf("%d\n%s", units(string(b)), b)
}

func item(seq uint64, status uint64, rootFields ...field) string {
	return b64(mf(2, vf(1, seq), mf(7, mf(1, vf(1, status), mf(4, mf(4, rootFields...))))))
}

// Downlink is the stream a downlink GET carries for t: the channel's own values, the conversation,
// the response id, the answer growing by words with the candidate pending, the answer final, and
// the frames that follow it.
func Downlink(t Turn) string {
	var b strings.Builder
	aid := 1
	next := func(v string) {
		b.WriteString(downFrame(aid, v))
		aid++
	}
	next("noop")
	next(base64.StdEncoding.EncodeToString(encode(sf(1, ""))))
	next(item(1, 0, mf(2, sf(1, t.Conversation), sf(2, ""))))
	next(item(2, 0, mf(2, sf(1, t.Conversation), sf(2, t.Response)), sf(18, t.Response), sf(21, Never+"-token")))
	root := func(text string, status uint64) []field {
		return []field{
			mf(2, sf(1, t.Conversation), sf(2, t.Response)),
			mf(5, sf(1, t.Candidate), mf(2, sf(1, text)), mf(9, vf(1, status)), sf(10, "en")),
			mf(6, sf(1, Never+" location"), sf(2, "SWML_DESCRIPTION_FROM_YOUR_INTERNET_ADDRESS")),
			sf(9, "US"), sf(40, ModelHeader), sf(43, t.Model),
		}
	}
	text := ""
	for _, w := range strings.SplitAfter(t.Answer, " ") {
		text += w
		next(item(uint64(aid), 0, root(text, 1)...))
	}
	next(item(uint64(aid), 1, root(t.Answer, 2)...))
	next(item(uint64(aid), 0, mf(2, sf(1, t.Conversation), sf(2, t.Response)), sf(26, Never+"-token")))
	next(base64.StdEncoding.EncodeToString(nil))
	return b.String()
}

// ---- StreamGenerate ----

// GenerateBody is t's StreamGenerate request form.
func GenerateBody(t Turn) string {
	conv := ""
	if t.Continues {
		conv = t.Conversation
	}
	inner, _ := json.Marshal([]any{[]any{t.Prompt, 0, nil, nil, nil, nil, 0}, nil, []any{conv, "", "", nil, nil, nil, nil, nil, nil, ""}})
	outer, _ := json.Marshal([]any{nil, string(inner)})
	return "f.req=" + url.QueryEscape(string(outer)) + "&at=" + url.QueryEscape(Never+"-token") + "&"
}

func jspbRoot(t Turn, text string, final bool) string {
	status := 1
	if final {
		status = 2
	}
	cand := make([]any, 9)
	cand[0] = t.Candidate
	cand[1] = []any{text}
	cand[8] = []any{status}
	root := make([]any, 43)
	root[1] = []any{t.Conversation, t.Response}
	root[4] = []any{cand}
	root[42] = t.Model
	b, _ := json.Marshal(root)
	return string(b)
}

// generateFrame is one StreamGenerate frame: its length in UTF-16 units counted from the newline,
// so covering that newline and the JSON.
func generateFrame(rows ...any) string {
	b, _ := json.Marshal(rows)
	return fmt.Sprintf("%d\n%s\n", units(string(b))+2, b)
}

// Generate is t's StreamGenerate answer: the prefix, the answer growing by words, the answer final,
// and a trailing row of the kind that carries no body.
func Generate(t Turn) string {
	var b strings.Builder
	b.WriteString(")]}'\n\n")
	text := ""
	for _, w := range strings.SplitAfter(t.Answer, " ") {
		text += w
		b.WriteString(generateFrame([]any{"wrb.fr", nil, jspbRoot(t, text, false)}))
	}
	b.WriteString(generateFrame([]any{"wrb.fr", nil, jspbRoot(t, t.Answer, true)}))
	b.WriteString(generateFrame([]any{"di", 120}, []any{"af.httprm", 119, Never, 3}))
	return b.String()
}

// ---- the server ----

// Server is a fake gemini.google.com and geminiweb-pa.clients6.google.com. A downlink answers the
// next turn added once its prompt uplink has arrived.
type Server struct {
	mu      sync.Mutex
	turns   []Turn
	prompts chan struct{}
	// Bodies are the uplink and StreamGenerate bodies it received, in order.
	Bodies []string
}

// Add queues t.
func (s *Server) Add(t Turn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.prompts == nil {
		s.prompts = make(chan struct{}, 16)
	}
	s.turns = append(s.turns, t)
}

func (s *Server) next() Turn {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.turns[0]
	s.turns = s.turns[1:]
	return t
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var raw strings.Builder
	buf := make([]byte, 32<<10)
	for r.Body != nil {
		n, err := r.Body.Read(buf)
		raw.Write(buf[:n])
		if err != nil {
			break
		}
	}
	flusher, _ := w.(http.Flusher)
	write := func(body string) {
		for len(body) > 0 {
			n := min(53, len(body))
			w.Write([]byte(body[:n]))
			body = body[n:]
			if flusher != nil {
				flusher.Flush()
			}
		}
	}
	switch {
	case r.URL.Path == "/v1/processSession" && r.Method == http.MethodPost:
		s.mu.Lock()
		s.Bodies = append(s.Bodies, raw.String())
		prompts := s.prompts
		s.mu.Unlock()
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		if r.URL.Query().Get("gsessionid") == "" {
			write("51\n[[0,[\"c\",\"fake-sid\",\"\",8,15,30000]]]")
			return
		}
		if strings.Contains(raw.String(), "ofs=1") {
			prompts <- struct{}{}
		}
		write("8\n[0,0,7]")
	case r.URL.Path == "/v1/processSession" && r.Method == http.MethodGet:
		s.mu.Lock()
		prompts := s.prompts
		s.mu.Unlock()
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		if flusher != nil {
			flusher.Flush()
		}
		<-prompts
		write(Downlink(s.next()))
	case strings.HasSuffix(r.URL.Path, "/assistant.lamda.BardFrontendService/StreamGenerate"):
		s.mu.Lock()
		s.Bodies = append(s.Bodies, raw.String())
		s.mu.Unlock()
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		write(Generate(s.next()))
	default:
		http.NotFound(w, r)
	}
}
