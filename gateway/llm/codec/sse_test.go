package codec

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/gateway/llm"
)

type sseEvent struct {
	name string
	data string
}

func collectSSE(body []byte) []sseEvent {
	var out []sseEvent
	for s := newSSEScanner(body); s.next(); {
		out = append(out, sseEvent{string(s.name), string(s.data)})
	}
	return out
}

func TestSSEEvents(t *testing.T) {
	tests := []struct {
		name string
		body string
		want []sseEvent
	}{
		{
			name: "LF with event names",
			body: "event: ping\ndata: {\"type\":\"ping\"}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
			want: []sseEvent{{"ping", `{"type":"ping"}`}, {"message_stop", `{"type":"message_stop"}`}},
		},
		{
			name: "CRLF and multi-line data",
			body: "data: {\"a\":\r\ndata: 1}\r\n\r\ndata: [DONE]\r\n\r\n",
			want: []sseEvent{{"", "{\"a\":\n1}"}, {"", "[DONE]"}},
		},
		{
			name: "CR line endings",
			body: "data: one\r\rdata: two\r\r",
			want: []sseEvent{{"", "one"}, {"", "two"}},
		},
		{
			name: "comments, ids and retry ignored",
			body: ": keep-alive\n\nid: 7\nretry: 1000\ndata: x\n\n: trailing comment\n",
			want: []sseEvent{{"", "x"}},
		},
		{
			name: "final event without blank line",
			body: "data: first\n\ndata: last",
			want: []sseEvent{{"", "first"}, {"", "last"}},
		},
		{
			name: "no space after colon and repeated blank lines",
			body: "\n\nevent:done\ndata:{}\n\n\n\n",
			want: []sseEvent{{"done", "{}"}},
		},
		{
			name: "only one leading space stripped",
			body: "data:  indented\n\n",
			want: []sseEvent{{"", " indented"}},
		},
		{
			name: "empty data line",
			body: "data:\n\n",
			want: []sseEvent{{"", ""}},
		},
		{
			name: "three data lines, mixed endings, an event without data not dispatched",
			body: "data: a\ndata:\ndata: c\n\ndata: d\ndata: e\r\n\r\nevent: x\n\nevent: y\n",
			want: []sseEvent{{"", "a\n\nc"}, {"", "d\ne"}},
		},
		{
			name: "a name without data does not carry over",
			body: "event: x\n\ndata: z\n\n",
			want: []sseEvent{{"", "z"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := collectSSE([]byte(tt.body))
			if !slices.Equal(got, tt.want) {
				t.Fatalf("sseEvents = %q, want %q", got, tt.want)
			}
			var ref []sseEvent
			for ev := range refSSEEvents([]byte(tt.body)) {
				ref = append(ref, sseEvent(ev))
			}
			if !slices.Equal(got, ref) {
				t.Fatalf("sseEvents = %q, reference %q", got, ref)
			}
		})
	}
}

func TestIsSSE(t *testing.T) {
	tests := []struct {
		body string
		want bool
	}{
		{"event: message_start\ndata: {}\n\n", true},
		{"data: {}\n\n", true},
		{"\r\n  data: {}\n\n", true},
		{": comment\n\ndata: {}\n\n", true},
		{"retry: 1000\nevent: message_start\ndata: {}\n\n", true},
		{"id: 1\ndata: {}\n\n", true},
		{`{"id":"msg_1"}`, false},
		{"  \n{\"data\": 1}", false},
		{"", false},
	}
	for _, tt := range tests {
		if got := isSSE([]byte(tt.body)); got != tt.want {
			t.Errorf("isSSE(%q) = %t, want %t", tt.body, got, tt.want)
		}
	}
}

func TestCutStream(t *testing.T) {
	tests := []struct {
		name, body, want string
		ok               bool
	}{
		{"whole stream", "data: a\n\ndata: b\n\n", "data: a\n\ndata: b\n\n", true},
		{"cut in an event's data", "data: a\n\ndata: {\"b\":", "data: a\n\n", true},
		{"cut after a data line", "event: x\ndata: a\n\nevent: y\ndata: b\n", "event: x\ndata: a\n\n", true},
		{"CRLF", "data: a\r\n\r\ndata: b\r\n", "data: a\r\n\r\n", true},
		{"CRLF cut inside the blank line", "data: a\r\n\r\ndata: b\r\n\r", "data: a\r\n\r\ndata: b\r\n\r", true},
		{"CR", "data: a\r\rdata: b\r", "data: a\r\r", true},
		{"LF then CRLF blank line", "data: a\n\r\ndata: b", "data: a\n\r\n", true},
		{"byte order mark", "\xef\xbb\xbfdata: a\n\ndata: b", "\xef\xbb\xbfdata: a\n\n", true},
		{"no event ended", "data: {\"a\":1", "", false},
		{"JSON", "{\"id\":\"msg_1\",\n\n\"content\":[", "", false},
		{"empty", "", "", false},
	}
	for _, tt := range tests {
		got, ok := CutStream([]byte(tt.body))
		if string(got) != tt.want || ok != tt.ok {
			t.Errorf("%s: CutStream(%q) = %q, %t; want %q, %t", tt.name, tt.body, got, ok, tt.want, tt.ok)
		}
	}
}

// A stream cut at any byte, as an adapter cuts a reply at its size limit, decodes: the cut event
// is skipped and counted, and not the reply. Cut to its whole events (CutStream), nothing is
// skipped, and a stream cut before its last event keeps every tool call it carried.
func TestCutStreamDecodes(t *testing.T) {
	for p, bodies := range streamBodies() {
		for _, whole := range bodies {
			s := string(whole)
			for _, body := range [][]byte{whole, []byte(strings.ReplaceAll(s, "\n", "\r\n")), []byte(strings.ReplaceAll(s, "\n", "\r"))} {
				full, err := DecodeResponse(p, body)
				if err != nil {
					t.Fatalf("%s: whole stream: %v", p, err)
				}
				last, ok := CutStream(body[:len(body)-1])
				if !ok {
					t.Fatalf("%s: no events before the last byte", p)
				}
				if r, err := DecodeResponse(p, last); err != nil || !reflect.DeepEqual(llm.ToolCalls(r.Parts), llm.ToolCalls(full.Parts)) {
					t.Errorf("%s: cut before its last event: %v, tool calls %+v, want %+v", p, err, r, llm.ToolCalls(full.Parts))
				}
				for n := 1; n < len(body); n += len(body)/97 + 1 {
					cut := body[:n]
					events, ok := CutStream(cut)
					if !ok {
						continue
					}
					if r, err := DecodeResponse(p, events); err != nil || r.Unread != 0 {
						t.Fatalf("%s cut at %d of %d, whole events: %v, %+v; want every event read", p, n, len(body), err, r)
					}
					if r, err := DecodeResponse(p, cut); err != nil || r.Unread > 1 {
						t.Fatalf("%s cut at %d of %d: %v, %+v; want the cut event skipped at most", p, n, len(body), err, r)
					}
				}
			}
		}
	}
}
