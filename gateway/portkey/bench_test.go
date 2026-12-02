package portkey

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/asymptote-labs/agent-beacon/gateway/events"
	"github.com/asymptote-labs/agent-beacon/gateway/internal/synth"
	"github.com/asymptote-labs/agent-beacon/gateway/pipeline"
)

type inlineAnalyzer struct{}

func (inlineAnalyzer) Name() string { return "inline" }
func (inlineAnalyzer) Inline() bool { return true }
func (inlineAnalyzer) Analyze(context.Context, *pipeline.Turn) (pipeline.Report, error) {
	return pipeline.Report{}, nil
}

// benchWebhook is a beforeRequestHook payload at turn k of a long session, as Portkey's webhook
// plugin sends it: the client's Chat Completions body under request.json.
func benchWebhook(k int) []byte {
	s := synth.NewScript(1, 0, k, 3000)
	pc := [][]byte{[]byte(`{"request":{"json":`)}
	pc = s.ChatRequest(pc, k, []byte("u"), synth.Benign)
	pc = append(pc, []byte(`,"text":"","isStreamingRequest":false,"isTransformed":false},"response":{"json":null,"text":"","statusCode":0,"isTransformed":false},`+
		`"provider":"openai","requestType":"chatComplete","metadata":{"_user":"alice","session_id":"s-1"},"eventType":"beforeRequestHook"}`))
	return synth.AppendJoin(nil, pc)
}

// BenchmarkWebhook is one request-phase webhook through the adapter's HTTP handler and a
// pipeline that analyzes before it answers: admission, the payload read into a pooled buffer, the
// envelope walk, the call built over the payload, and the whole call. A short session shows the
// adapter's per-call overhead; a long one, how it scales with the body.
func BenchmarkWebhook(b *testing.B) {
	for _, k := range []int{1, 100} {
		payload := benchWebhook(k)
		b.Run(fmt.Sprintf("turns=%d/%dKB", k, len(payload)>>10), func(b *testing.B) {
			ev, err := events.New(events.Config{})
			if err != nil {
				b.Fatal(err)
			}
			p := pipeline.New(pipeline.Config{Analyzers: []pipeline.Analyzer{ev, inlineAnalyzer{}}})
			defer p.Close()
			a, err := New(Config{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
			if err != nil {
				b.Fatal(err)
			}
			h := a.(*adapter).handler(p)
			b.SetBytes(int64(len(payload)))
			b.ReportAllocs()
			for b.Loop() {
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/portkey/webhook", bytes.NewReader(payload)))
				if rec.Code != http.StatusOK {
					b.Fatal(rec.Body.String())
				}
			}
		})
	}
}
