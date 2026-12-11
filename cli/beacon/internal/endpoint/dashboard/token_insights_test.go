package dashboard

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/tokens"
)

func TestTokensEndpointInsightsRetainModelLessCompactionWithinFilters(t *testing.T) {
	testenv.SetHome(t, t.TempDir())
	log := filepath.Join(t.TempDir(), "runtime.jsonl")
	lines := `{"timestamp":"2026-06-11T10:00:00Z","event":{"action":"token.usage"},"endpoint":{"hostname":"host"},"harness":{"name":"cursor"},"session":{"id":"s"},"model":"claude-sonnet-4-5","gen_ai":{"context":{"used_tokens":93000,"limit_tokens":100000}}}
{"timestamp":"2026-06-11T10:01:00Z","event":{"action":"session.compacting"},"endpoint":{"hostname":"host"},"harness":{"name":"cursor"},"session":{"id":"s"}}
{"timestamp":"2026-06-11T10:03:00Z","event":{"action":"session.compacted"},"endpoint":{"hostname":"host"},"harness":{"name":"cursor","collection_method":"hook"},"session":{"id":"s"}}
`
	if err := os.WriteFile(log, []byte(lines), 0600); err != nil {
		t.Fatal(err)
	}
	h, err := Handler(Options{UserMode: true, LogPath: log})
	if err != nil {
		t.Fatal(err)
	}
	get := func(endpoint string) tokens.Report {
		t.Helper()
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, endpoint, nil))
		var report tokens.Report
		if err := json.Unmarshal(rec.Body.Bytes(), &report); rec.Code != http.StatusOK || err != nil {
			t.Fatalf("status %d: %s (%v)", rec.Code, rec.Body, err)
		}
		return report
	}
	full := get("/api/tokens?model=claude-sonnet-4-5")
	if full.TotalEvents != 1 || full.EventsWithUsage != 0 || full.Insights == nil || len(*full.Insights) != 1 || !strings.Contains((*full.Insights)[0].Detail, "completions in 1") {
		t.Fatalf("full report: %+v", full.Insights)
	}
	bounded := get("/api/tokens?model=claude-sonnet-4-5&until=2026-06-11T10:02:00Z")
	if bounded.Insights == nil || len(*bounded.Insights) != 1 || !strings.Contains((*bounded.Insights)[0].Detail, "starts were observed in 1 session(s) and completions in 0") {
		t.Fatalf("bounded report: %+v", bounded.Insights)
	}
	empty := get("/api/tokens?model=nonexistent")
	if empty.Insights == nil || len(*empty.Insights) != 0 || len(empty.InsightCoverage) != 2 ||
		empty.InsightCoverage[0].Status != tokens.InsightInsufficientTelemetry || empty.InsightCoverage[1].Status != tokens.InsightInsufficientTelemetry {
		t.Fatalf("empty report: %+v", empty.Insights)
	}
}

func TestTokensEndpointInsightsCompactionCannotClaimSessionUser(t *testing.T) {
	testenv.SetHome(t, t.TempDir())
	log := filepath.Join(t.TempDir(), "runtime.jsonl")
	lines := `{"timestamp":"2026-06-11T09:59:00Z","event":{"action":"session.compacting"},"endpoint":{"hostname":"host"},"harness":{"name":"cursor","collection_method":"otlp"},"session":{"id":"s"},"user":{"name":"otel","uid":"998"}}
{"timestamp":"2026-06-11T10:00:00Z","event":{"action":"session.started"},"endpoint":{"hostname":"host"},"harness":{"name":"cursor","collection_method":"hook"},"session":{"id":"s"},"user":{"name":"alice","uid":"501"}}
{"timestamp":"2026-06-11T10:01:00Z","event":{"action":"token.usage"},"endpoint":{"hostname":"host"},"harness":{"name":"cursor"},"session":{"id":"s"},"model":"claude-sonnet-4-5","gen_ai":{"usage":{"input_tokens":10},"context":{"used_tokens":93000,"limit_tokens":100000}}}
{"timestamp":"2026-06-11T10:02:00Z","event":{"action":"session.compacted"},"endpoint":{"hostname":"host"},"harness":{"name":"cursor","collection_method":"poll"},"session":{"id":"s"},"user":{"name":"sync","uid":"999"}}
`
	if err := os.WriteFile(log, []byte(lines), 0600); err != nil {
		t.Fatal(err)
	}
	h, err := Handler(Options{UserMode: true, LogPath: log})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/tokens", nil))
	var report tokens.Report
	if err := json.Unmarshal(rec.Body.Bytes(), &report); rec.Code != http.StatusOK || err != nil {
		t.Fatalf("status %d: %s (%v)", rec.Code, rec.Body, err)
	}
	if len(report.ByUser) != 1 || report.ByUser[0].Key != "alice [501]" {
		t.Fatalf("users = %+v; want the live session user", report.ByUser)
	}
	if report.Insights == nil || len(*report.Insights) != 1 || (*report.Insights)[0].Compaction == nil || (*report.Insights)[0].Compaction.CompletionSessions != 1 {
		t.Fatalf("compaction missing from findings: %+v", report.Insights)
	}
}
