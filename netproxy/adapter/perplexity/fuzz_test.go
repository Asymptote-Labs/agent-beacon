package perplexity

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/netproxy/internal/perplexityfake"
	"github.com/asymptote-labs/agent-beacon/netproxy/proxy"
)

// Whatever a question or its answer stream carries, reading them must not panic or grow without
// bound, the JSON patches included.
func FuzzAsk(f *testing.F) {
	f.Add(perplexityfake.Request(tidesTurn), []byte(perplexityfake.Stream(tidesTurn)))
	f.Add([]byte(`{"query_str":"q","params":{}}`), []byte("event: message\ndata: {\"context_uuid\":\"t\",\"blocks\":["+
		`{"intended_usage":"workflow_root","diff_block":{"patches":[{"op":"add","path":"/steps/-","value":[1]},`+
		`{"op":"remove","path":"/steps/0/0"},{"op":"add","path":"","value":[]},{"op":"replace","path":"/0/~1/x"}]}}]}`+
		"\n\nevent: end_of_stream\ndata: {}\n\n"))
	f.Fuzz(func(t *testing.T, req, body []byte) {
		a := New(Config{Sink: newSink()})
		x := &proxy.Exchange{ID: 1, Host: Host, Peer: proxy.Peer{UID: "501"}, Request: httptest.NewRequest(http.MethodPost, "https://"+Host+AskPath, nil)}
		gate := a.Open(x).(proxy.Gate)
		if gate.Check(req) != nil {
			return
		}
		gate.Response(&http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}})
		for _, piece := range strings.SplitAfter(string(body), "\n") {
			gate.ResponseBody([]byte(piece))
		}
		gate.Close(nil)
	})
}
