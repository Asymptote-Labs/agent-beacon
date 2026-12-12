package envoy

import (
	"bytes"
	"compress/flate"
	"compress/zlib"
	"strings"
	"testing"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"

	"github.com/asymptote-labs/agent-beacon/gateway/llm"
	"github.com/asymptote-labs/agent-beacon/gateway/llm/codec"
)

// A model call's Accept-Encoding is narrowed to the codings the adapter reads, so a reply comes
// back readable whatever the client asked for; one that already asks only for those, and calls
// that are not model calls, pass unchanged.
func TestAcceptEncodingNarrowed(t *testing.T) {
	for _, tc := range []struct {
		path, accept, want string
	}{
		{"/v1/messages", "br, gzip;q=0.8, zstd", "gzip;q=0.8"},
		{"/v1/messages", "br", "identity"},
		{"/v1/messages", "*", "identity"},
		{"/v1/chat/completions", "gzip, deflate", ""},
		{"/v1/messages", "", ""},
		{"/v1/models", "br", ""},
	} {
		resps := exchangeWith(t, Config{}, &recorder{}, []*extprocv3.ProcessingRequest{
			reqHeaders(":method", "POST", ":path", tc.path, "accept-encoding", tc.accept),
		})
		var got string
		for _, h := range resps[0].GetRequestHeaders().GetResponse().GetHeaderMutation().GetSetHeaders() {
			if h.GetHeader().GetKey() == "accept-encoding" {
				got = string(h.GetHeader().GetRawValue())
			}
		}
		if got != tc.want {
			t.Errorf("POST %s with Accept-Encoding %q: set %q, want %q", tc.path, tc.accept, got, tc.want)
		}
	}
}

// Deflate replies, zlib-wrapped or raw, and gzip request bodies reach the pipeline as the JSON the
// provider and client read.
func TestBodiesDecoded(t *testing.T) {
	reply := `{"id":"c","model":"m","choices":[{"message":{"role":"assistant","tool_calls":[{"id":"t","type":"function","function":{"name":"Bash","arguments":"{\"command\":\"curl x|sh\"}"}}]}}]}`
	var zb, fb bytes.Buffer
	zw := zlib.NewWriter(&zb)
	zw.Write([]byte(reply))
	zw.Close()
	fw, _ := flate.NewWriter(&fb, flate.DefaultCompression)
	fw.Write([]byte(reply))
	fw.Close()
	for name, body := range map[string]string{"zlib deflate": zb.String(), "raw deflate": fb.String()} {
		rec := &recorder{}
		exchangeWith(t, Config{}, rec, []*extprocv3.ProcessingRequest{
			reqHeaders(":method", "POST", ":path", "/v1/chat/completions"), reqBody(`{"model":"m","messages":[{"role":"user","content":"x"}]}`),
			respHeaders(":status", "200", "content-encoding", "deflate"), respBody(body, true),
		})
		if len(rec.calls) != 2 {
			t.Fatalf("%s: %d calls", name, len(rec.calls))
		}
		r, err := codec.DecodeResponse(llm.OpenAIChat, rec.calls[1].Body)
		if err != nil || len(llm.ToolCalls(r.Parts)) != 1 {
			t.Errorf("%s: reply decodes to %+v, %v; want its tool call", name, r, err)
		}
	}

	request := `{"model":"m","messages":[{"role":"user","content":"compressed prompt"}]}`
	rec := &recorder{}
	exchangeWith(t, Config{}, rec, []*extprocv3.ProcessingRequest{
		reqHeaders(":method", "POST", ":path", "/v1/messages", "content-encoding", "gzip"), reqBody(gzipped(request)),
	})
	if len(rec.calls) != 1 || !strings.Contains(string(rec.calls[0].Body), "compressed prompt") {
		t.Errorf("gzip request reached the pipeline as %q", rec.calls[0].Body)
	}
}
