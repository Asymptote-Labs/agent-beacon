package chatgpt

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/netproxy/internal/chatgptfake"
	"github.com/asymptote-labs/agent-beacon/netproxy/proxy"
)

// Whatever a stream carries, reading it must not panic, hang or grow without bound; a snapshot the
// same.
func FuzzStream(f *testing.F) {
	turn := basic
	turn.Search = []string{"q"}
	turn.Thoughts = []string{"t"}
	f.Add(chatgptfake.SendRequest(turn), []byte(chatgptfake.Stream(turn)))
	send, resume := chatgptfake.Handoff(turn, 6)
	f.Add(chatgptfake.SendRequest(turn), []byte(send+resume))
	f.Add([]byte(`{"conversation_id":"c","messages":[{"author":{"role":"user"},"content":{"parts":["x"]}}]}`),
		[]byte(`data: {"o":"patch","p":"","v":[{"o":"patch","v":[{"o":"append","p":"/a/b/0","v":[1]}]}]}`+"\n\n"+
			`data: {"o":"remove","p":"/message/content/parts/0"}`+"\n\n"+`data: {"c":-1,"v":{}}`+"\n\n"))
	f.Add(chatgptfake.SendRequest(turn), chatgptfake.Snapshot(turn))
	f.Fuzz(func(t *testing.T, req, body []byte) {
		fx := newFixture(nil)
		x := fx.exchange(http.MethodPost, sendURL, "501", safari)
		gate := fx.a.Open(x).(proxy.Gate)
		if gate.Check(req) != nil {
			return
		}
		gate.Response(&http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}})
		for _, piece := range strings.SplitAfter(string(body), "\n") {
			gate.ResponseBody([]byte(piece))
		}
		gate.Close(nil)
		for _, h := range fx.holds {
			h()
		}
		snap := fx.a.Open(fx.exchange(http.MethodGet, "/backend-api/conversation/"+basic.Conversation, "501", safari))
		snap.Response(&http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}})
		snap.ResponseBody(body)
		done := make(chan struct{})
		go func() { snap.Close(nil); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("a snapshot hung")
		}
	})
}
