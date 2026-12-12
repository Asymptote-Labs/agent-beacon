package dashboard

import (
	"bufio"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/pricing"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/tokens"
)

// BenchmarkTokenReport compares the dashboard's read, rollup, and JSON response
// with and without insights using identical log contents and pricing.
func BenchmarkTokenReport(b *testing.B) {
	for _, n := range []int{10_000, 100_000} {
		b.Run(fmt.Sprintf("events_%d", n), func(b *testing.B) {
			path := benchmarkTokenLog(b, n)
			pricer := pricing.NewPricer(pricing.Default(), nil)
			query := EventQuery{}
			for _, mode := range []struct {
				name     string
				insights bool
			}{{"totals", false}, {"insights", true}} {
				b.Run(mode.name, func(b *testing.B) {
					options := tokens.Options{TopLimit: 20, BucketSize: time.Hour, Pricer: pricer, IncludeInsights: mode.insights}
					b.ReportAllocs()
					for b.Loop() {
						rec := httptest.NewRecorder()
						writeTokenReport(rec, path, query, options)
						if rec.Code != http.StatusOK {
							b.Fatalf("status %d: %s", rec.Code, rec.Body)
						}
					}
				})
			}
		})
	}
}

func benchmarkTokenLog(b *testing.B, n int) string {
	b.Helper()
	path := filepath.Join(b.TempDir(), "runtime.jsonl")
	f, err := os.Create(path)
	if err != nil {
		b.Fatal(err)
	}
	defer f.Close()
	w := bufio.NewWriter(f)
	start := time.Date(2026, 6, 11, 10, 0, 0, 0, time.UTC)
	for i := range n {
		at := start.Add(time.Duration(i) * time.Second).Format(time.RFC3339)
		session := i % 1000
		if i%23 == 0 {
			if _, err := fmt.Fprintf(w, `{"timestamp":%q,"event":{"action":"session.compacted"},"endpoint":{"hostname":"test"},"harness":{"name":"claude_code","collection_method":"hook"},"session":{"id":"session-%d"}}`+"\n", at, session); err != nil {
				b.Fatal(err)
			}
			continue
		}
		input, context := 20_000, ""
		if i%5 == 0 {
			context = `,"context":{"used_tokens":95000,"limit_tokens":100000}`
		}
		if i%7 == 0 {
			input = 180_000
		}
		if _, err := fmt.Fprintf(w, `{"timestamp":%q,"event":{"action":"token.usage"},"endpoint":{"hostname":"test"},"harness":{"name":"claude_code","collection_method":"otlp"},"session":{"id":"session-%d"},"message":"claude_code.api_request","model":"claude-sonnet-4-5","gen_ai":{"usage":{"input_tokens":%d,"output_tokens":500,"cache_read":{"input_tokens":5000},"cache_creation":{"input_tokens":0}}%s}}`+"\n", at, session, input, context); err != nil {
			b.Fatal(err)
		}
	}
	if err := w.Flush(); err != nil {
		b.Fatal(err)
	}
	return path
}
