package falconhecexporter

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/config/configretry"
	"go.opentelemetry.io/collector/consumer"
	"go.opentelemetry.io/collector/exporter"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/processor/processortest"

	"github.com/asymptote-labs/agent-beacon/collector-builder/exporter/beaconjsonexporter/internal/beaconevent"
	"github.com/asymptote-labs/agent-beacon/collector-builder/exporter/beaconjsonexporter/privacyprocessor"
)

func TestPrivacyPipelineRedactsBeforeFalconHTTP(t *testing.T) {
	const secret = "synthetic-forwarding-secret"
	var received string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload hecPayload
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Error(err)
		}
		data, _ := json.Marshal(payload.Event)
		received = string(data)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	cfg := createDefaultConfig()
	cfg.Endpoint, cfg.Token = server.URL, "test-ingest-token"
	exp, err := newExporter(cfg, exporter.Settings{})
	if err != nil {
		t.Fatal(err)
	}
	next, err := consumer.NewLogs(exp.consumeLogs)
	if err != nil {
		t.Fatal(err)
	}
	proc, err := privacyprocessor.NewFactory().CreateLogs(context.Background(), processortest.NewNopSettings(component.MustNewType("beacon_privacy")), &privacyprocessor.Config{}, next)
	if err != nil {
		t.Fatal(err)
	}
	logs := plog.NewLogs()
	record := logs.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
	record.Body().SetStr("prompt submitted")
	record.Attributes().PutStr("beacon.event.action", "prompt.submitted")
	record.Attributes().PutStr("service.name", "claude-code")
	record.Attributes().PutStr("gen_ai.prompt", "keep ordinary text token="+secret)
	record.Attributes().PutStr("password", secret)
	if err := proc.ConsumeLogs(context.Background(), logs); err != nil {
		t.Fatal(err)
	}
	if received == "" || strings.Contains(received, secret) || !strings.Contains(received, "[REDACTED]") || !strings.Contains(received, "keep ordinary text") {
		t.Fatalf("HEC payload did not preserve redacted prompt: %s", received)
	}
}

func TestConfigValidateRequiresEndpointAndToken(t *testing.T) {
	cfg := createDefaultConfig()
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected missing endpoint error")
	}
	cfg.Endpoint = "https://logscale.example/api/v1/ingest/hec"
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected missing token error")
	}
	cfg.Token = "ingest-token"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
}

func TestConsumeLogsSendsBearerHECPayload(t *testing.T) {
	var gotAuth string
	var gotContentType string
	var payload hecPayload
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotContentType = r.Header.Get("Content-Type")
		decoder := json.NewDecoder(r.Body)
		if err := decoder.Decode(&payload); err != nil {
			t.Fatalf("decode payload: %v", err)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	exp, err := newExporter(&Config{
		Endpoint:      server.URL,
		Token:         "ingest-token",
		Source:        "beacon-endpoint-agent",
		Sourcetype:    "json",
		Index:         "beacon-repo",
		Timeout:       time.Second,
		QueueSettings: createDefaultConfig().QueueSettings,
		RetrySettings: createDefaultConfig().RetrySettings,
	}, exporter.Settings{})
	if err != nil {
		t.Fatalf("newExporter returned error: %v", err)
	}

	logs := plog.NewLogs()
	rec := logs.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
	ts := time.Date(2024, 11, 18, 12, 31, 40, 251000000, time.UTC)
	rec.SetTimestamp(pcommon.Timestamp(ts.UnixNano()))
	rec.Body().SetStr("prompt submitted")
	rec.Attributes().PutStr("beacon.event.action", "prompt.submitted")
	rec.Attributes().PutStr("gen_ai.prompt", "summarize this")
	rec.Attributes().PutStr("service.name", "claude-code")

	if err := exp.consumeLogs(context.Background(), logs); err != nil {
		t.Fatalf("consumeLogs returned error: %v", err)
	}

	if gotAuth != "Bearer ingest-token" {
		t.Fatalf("Authorization = %q, want Bearer token", gotAuth)
	}
	if !strings.HasPrefix(gotContentType, "text/plain") {
		t.Fatalf("Content-Type = %q, want text/plain", gotContentType)
	}
	if payload.Source != "beacon-endpoint-agent" || payload.Sourcetype != "json" || payload.Index != "beacon-repo" {
		t.Fatalf("wrapper metadata missing: %#v", payload)
	}
	if payload.Event == nil {
		t.Fatal("payload event is nil")
	}
	if payload.Event["@timestamp"] != "2024-11-18T12:31:40.251Z" {
		t.Fatalf("@timestamp = %#v", payload.Event["@timestamp"])
	}
	if payload.Event["vendor"] != "beacon" || payload.Event["product"] != "endpoint-agent" {
		t.Fatalf("Beacon fields were not nested in event object: %#v", payload.Event)
	}
	if _, ok := payload.Event["@timestamp"].(string); !ok {
		t.Fatalf("@timestamp should be a string: %#v", payload.Event["@timestamp"])
	}
	// The payload is the runtime log's line, identified, and left unsequenced so retries of a
	// failed batch produce the exact same event.id for unkeyed events.
	info, _ := payload.Event["event"].(map[string]interface{})
	if info["id"] == nil || info["id"] == "" {
		t.Fatalf("payload lacks the written line's event.id: %#v", payload.Event)
	}
	if _, hasSeq := payload.Event["sequence"]; hasSeq {
		t.Fatalf("unkeyed Falcon payload should not carry an exporter sequence: %#v", payload.Event)
	}
	// A retry of the same log record must emit the identical event.id.
	firstID := info["id"]
	if err := exp.consumeLogs(context.Background(), logs); err != nil {
		t.Fatalf("retry consumeLogs returned error: %v", err)
	}
	retryInfo, _ := payload.Event["event"].(map[string]interface{})
	if retryInfo["id"] != firstID {
		t.Fatalf("retry event.id = %v, want %v", retryInfo["id"], firstID)
	}
	if payload.Time != float64(ts.UnixNano())/float64(time.Second) {
		t.Fatalf("time = %.9f, want %.9f", payload.Time, float64(ts.UnixNano())/float64(time.Second))
	}
}

func TestHECPayloadUsesObservedAtForSubsecondTimestamp(t *testing.T) {
	exp := &falconExporter{cfg: createDefaultConfig(), lines: newLineWriter("")}
	ts := time.Date(2024, 11, 18, 12, 31, 40, 251000000, time.UTC)
	event := testEvent(ts.Format(time.RFC3339))
	event.ObservedAt = ts
	payload, err := exp.hecPayload(event)
	if err != nil {
		t.Fatalf("hecPayload returned error: %v", err)
	}
	if payload.Event["@timestamp"] != "2024-11-18T12:31:40.251Z" {
		t.Fatalf("@timestamp = %#v", payload.Event["@timestamp"])
	}
	if payload.Time != float64(ts.UnixNano())/float64(time.Second) {
		t.Fatalf("time = %.9f, want %.9f", payload.Time, float64(ts.UnixNano())/float64(time.Second))
	}
}

func TestConsumeLogsReturnsErrorForNonSuccess(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusUnauthorized)
	}))
	defer server.Close()
	exp, err := newExporter(&Config{
		Endpoint:      server.URL,
		Token:         "bad-token",
		Timeout:       time.Second,
		QueueSettings: createDefaultConfig().QueueSettings,
		RetrySettings: configNoRetry(),
	}, exporter.Settings{})
	if err != nil {
		t.Fatalf("newExporter returned error: %v", err)
	}
	logs := plog.NewLogs()
	logs.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty().Body().SetStr("hello")
	err = exp.consumeLogs(context.Background(), logs)
	if err == nil || !strings.Contains(err.Error(), "status 401") {
		t.Fatalf("consumeLogs error = %v, want status 401", err)
	}
}

func TestHECPayloadDoesNotMutateCanonicalEvent(t *testing.T) {
	exp := &falconExporter{cfg: createDefaultConfig(), lines: newLineWriter("")}
	event := testEvent("2024-11-18T12:31:40.251Z")
	payload, err := exp.hecPayload(event)
	if err != nil {
		t.Fatalf("hecPayload returned error: %v", err)
	}
	if _, ok := payload.Event["@timestamp"]; !ok {
		t.Fatal("payload missing @timestamp")
	}
	if data, err := json.Marshal(event); err != nil {
		t.Fatal(err)
	} else if strings.Contains(string(data), "@timestamp") {
		t.Fatalf("canonical event mutated with @timestamp: %s", string(data))
	}
}

func testEvent(timestamp string) beaconevent.Event {
	return beaconevent.Event{
		ObservedAt:    mustParseTime(timestamp),
		Timestamp:     timestamp,
		Vendor:        "beacon",
		Product:       "endpoint-agent",
		SchemaVersion: "1.0",
		Event:         beaconevent.EventInfo{Kind: "agent_runtime", Action: "tool.invoked"},
		Severity:      "info",
		Harness:       beaconevent.HarnessInfo{Name: "test"},
	}
}

func mustParseTime(value string) time.Time {
	ts, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		panic(err)
	}
	return ts
}

func configNoRetry() configretry.BackOffConfig {
	cfg := createDefaultConfig().RetrySettings
	cfg.Enabled = false
	return cfg
}

// With peer_user, LogScale records the account beacon_peer resolved, as runtime.jsonl does.
func TestPeerUserReachesFalconPayload(t *testing.T) {
	t.Setenv("USER", "root")
	var payload hecPayload
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Error(err)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	cfg := createDefaultConfig()
	cfg.Endpoint, cfg.Token, cfg.PeerUser = server.URL, "test-ingest-token", true
	exp, err := newExporter(cfg, exporter.Settings{})
	if err != nil {
		t.Fatal(err)
	}
	logs := plog.NewLogs()
	rl := logs.ResourceLogs().AppendEmpty()
	rl.Resource().Attributes().PutStr("service.name", "claude-code")
	rl.Resource().Attributes().PutStr(beaconevent.PeerUIDAttribute, "1001")
	rl.Resource().Attributes().PutStr(beaconevent.PeerUserAttribute, "alice")
	rec := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
	rec.Body().SetStr("prompt submitted")
	rec.Attributes().PutStr("beacon.event.action", "prompt.submitted")
	if err := exp.consumeLogs(context.Background(), logs); err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(payload.Event)
	var event struct {
		User beaconevent.UserInfo `json:"user"`
	}
	if err := json.Unmarshal(data, &event); err != nil {
		t.Fatal(err)
	}
	if event.User.Name != "alice" || event.User.UID != "1001" {
		t.Fatalf("falcon user = %+v, want alice/1001: %s", event.User, data)
	}
}
