package beaconjsonexporter

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.opentelemetry.io/collector/consumer/consumertest"
	"go.opentelemetry.io/collector/exporter"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"go.opentelemetry.io/collector/processor/processortest"

	"github.com/asymptote-labs/agent-beacon/collector-builder/exporter/beaconjsonexporter/privacyprocessor"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

func TestExporterDeidentifiesRetainedContent(t *testing.T) {
	asymptoteobserve.ResetDeidentifierCache()
	t.Cleanup(asymptoteobserve.ResetDeidentifierCache)

	cfgPath := filepath.Join(t.TempDir(), "config.json")
	cfgBody := `{"user_mode":true,"deidentify":{"enabled":true,"custom_terms":[{"label":"PROJECT","term":"Project Aurora"}]}}`
	if err := os.WriteFile(cfgPath, []byte(cfgBody), 0o600); err != nil {
		t.Fatal(err)
	}

	exp, logPath := newTestExporter(t, func(cfg *Config) {
		cfg.DeidentifyConfig = cfgPath
	})

	logs := plog.NewLogs()
	rl := logs.ResourceLogs().AppendEmpty()
	rl.Resource().Attributes().PutStr("service.name", "claude-code")
	sl := rl.ScopeLogs().AppendEmpty()
	rec := sl.LogRecords().AppendEmpty()
	rec.Body().SetStr("claude_code.user_prompt")
	rec.Attributes().PutStr("event.name", "user_prompt")
	rec.Attributes().PutStr("session.id", "collector-sess")
	rec.Attributes().PutStr("prompt", "Dear Jane Doe, send Project Aurora report to alice@acme.example for $2,500.")

	if err := exp.consumeLogs(context.Background(), logs); err != nil {
		t.Fatalf("consumeLogs: %v", err)
	}

	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(string(raw))
	for _, leaked := range []string{"Jane Doe", "Project Aurora", "alice@acme.example", "$2,500"} {
		if strings.Contains(line, leaked) {
			t.Errorf("exported line leaked %q: %s", leaked, line)
		}
	}

	var decoded asymptoteobserve.Event
	if err := json.Unmarshal([]byte(line), &decoded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if decoded.Content == nil || decoded.Content.Retention != asymptoteobserve.ContentRetentionDeidentified {
		t.Fatalf("Content = %+v, want retention=deidentified", decoded.Content)
	}
}

func TestNewExporterFailsClosedOnInvalidCustomPattern(t *testing.T) {
	asymptoteobserve.ResetDeidentifierCache()
	t.Cleanup(asymptoteobserve.ResetDeidentifierCache)

	cfgPath := filepath.Join(t.TempDir(), "bad-config.json")
	if err := os.WriteFile(cfgPath, []byte(`{"deidentify":{"enabled":true,"custom_terms":[{"label":"PROJECT","term":"Orion"}],"custom_patterns":[{"label":"BAD","pattern":"[invalid"}]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	cfg := createDefaultConfig()
	cfg.Path = logPath
	cfg.DeidentifyConfig = cfgPath
	exp, err := newExporter(cfg, exporter.Settings{})
	if err != nil {
		t.Fatalf("newExporter refused to start on invalid custom pattern; want fail-closed fallback: %v", err)
	}

	logs := plog.NewLogs()
	rl := logs.ResourceLogs().AppendEmpty()
	rl.Resource().Attributes().PutStr("service.name", "claude-code")
	rec := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
	rec.Body().SetStr("claude_code.user_prompt")
	rec.Attributes().PutStr("event.name", "user_prompt")
	rec.Attributes().PutStr("session.id", "fallback-sess")
	rec.Attributes().PutStr("prompt", "Email alice@acme.example about Orion.")
	if err := exp.consumeLogs(context.Background(), logs); err != nil {
		t.Fatalf("consumeLogs: %v", err)
	}
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "alice@acme.example") || strings.Contains(string(raw), "Orion") {
		t.Fatalf("fallback exporter leaked PII: %s", string(raw))
	}
}

func TestPrivacyProcessorDeidentifiesLogsAndTraces(t *testing.T) {
	asymptoteobserve.ResetDeidentifierCache()
	t.Cleanup(asymptoteobserve.ResetDeidentifierCache)

	cfgPath := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(cfgPath, []byte(`{"deidentify":{"enabled":true,"custom_terms":[{"label":"CLIENT","term":"Northwind"}]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	factory := privacyprocessor.NewFactory()
	cfg := factory.CreateDefaultConfig().(*privacyprocessor.Config)
	cfg.DeidentifyConfig = cfgPath

	logsSink := &consumertest.LogsSink{}
	lp, err := factory.CreateLogs(context.Background(), processortest.NewNopSettings(factory.Type()), cfg, logsSink)
	if err != nil {
		t.Fatalf("CreateLogs: %v", err)
	}
	logs := plog.NewLogs()
	rl := logs.ResourceLogs().AppendEmpty()
	rl.Resource().Attributes().PutStr("service.name", "claude-code")
	rec := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
	rec.Attributes().PutStr("session.id", "otlp-sess")
	rec.Attributes().PutStr("prompt", "Dear Jane Doe, email alice@northwind.example about Northwind for $3,500.")
	rec.Body().SetStr("Contact: Jane Doe at Northwind")
	if err := lp.ConsumeLogs(context.Background(), logs); err != nil {
		t.Fatalf("ConsumeLogs: %v", err)
	}
	gotRec := logsSink.AllLogs()[0].ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0)
	gotPrompt, _ := gotRec.Attributes().Get("prompt")
	for _, leaked := range []string{"Jane Doe", "alice@northwind.example", "Northwind", "$3,500"} {
		if strings.Contains(gotPrompt.AsString(), leaked) || strings.Contains(gotRec.Body().AsString(), leaked) {
			t.Errorf("privacyprocessor log leaked %q: prompt=%q body=%q", leaked, gotPrompt.AsString(), gotRec.Body().AsString())
		}
	}

	tracesSink := &consumertest.TracesSink{}
	tp, err := factory.CreateTraces(context.Background(), processortest.NewNopSettings(factory.Type()), cfg, tracesSink)
	if err != nil {
		t.Fatalf("CreateTraces: %v", err)
	}
	traces := ptrace.NewTraces()
	rs := traces.ResourceSpans().AppendEmpty()
	rs.Resource().Attributes().PutStr("service.name", "codex")
	sp := rs.ScopeSpans().AppendEmpty().Spans().AppendEmpty()
	sp.SetName("Send invoice to alice@northwind.example")
	sp.Attributes().PutStr("session.id", "otlp-sess")
	sp.Attributes().PutStr("gen_ai.prompt", "Northwind bill $9,000")
	if err := tp.ConsumeTraces(context.Background(), traces); err != nil {
		t.Fatalf("ConsumeTraces: %v", err)
	}
	gotSpan := tracesSink.AllTraces()[0].ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0)
	gotSpanPrompt, _ := gotSpan.Attributes().Get("gen_ai.prompt")
	for _, leaked := range []string{"alice@northwind.example", "Northwind", "$9,000"} {
		if strings.Contains(gotSpan.Name(), leaked) || strings.Contains(gotSpanPrompt.AsString(), leaked) {
			t.Errorf("privacyprocessor trace leaked %q: name=%q prompt=%q", leaked, gotSpan.Name(), gotSpanPrompt.AsString())
		}
	}

	// Serialized JSON attributes and bytes bodies with escaped newlines must decode first so
	// entities at line starts are matched and output stays valid JSON.
	jsonLogsSink := &consumertest.LogsSink{}
	cfgLim := factory.CreateDefaultConfig().(*privacyprocessor.Config)
	cfgLim.DeidentifyConfig = cfgPath
	cfgLim.StringLimit = 64
	lpLim, err := factory.CreateLogs(context.Background(), processortest.NewNopSettings(factory.Type()), cfgLim, jsonLogsSink)
	if err != nil {
		t.Fatalf("CreateLogs(limit): %v", err)
	}
	jsonLogs := plog.NewLogs()
	jrl := jsonLogs.ResourceLogs().AppendEmpty()
	jrl.Resource().Attributes().PutStr("service.name", "claude-code")
	jrec := jrl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
	jrec.Attributes().PutStr("session.id", "otlp-json-sess")
	jrec.Attributes().PutStr("gen_ai.input.messages", `[{"role":"user","content":"Hello\nAcme Holdings Inc.\nalice@northwind.example\nNorthwind"}]`)
	jrec.Body().SetEmptyBytes().FromRaw([]byte(`{"note":"Line1\nAcme Holdings Inc.\nalice@northwind.example"}`))
	if err := lpLim.ConsumeLogs(context.Background(), jsonLogs); err != nil {
		t.Fatalf("ConsumeLogs(json): %v", err)
	}
	gotJRec := jsonLogsSink.AllLogs()[0].ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0)
	gotMsgAttr, _ := gotJRec.Attributes().Get("gen_ai.input.messages")
	var parsedAttr interface{}
	if err := json.Unmarshal([]byte(gotMsgAttr.AsString()), &parsedAttr); err != nil {
		t.Fatalf("de-identified JSON attribute is not valid JSON: %v\nraw=%s", err, gotMsgAttr.AsString())
	}
	for _, leaked := range []string{"Acme Holdings Inc.", "alice@northwind.example", "Northwind"} {
		if strings.Contains(gotMsgAttr.AsString(), leaked) {
			t.Errorf("JSON attribute leaked %q: %s", leaked, gotMsgAttr.AsString())
		}
	}
	bodyStr := string(gotJRec.Body().Bytes().AsRaw())
	var parsedBody interface{}
	if err := json.Unmarshal([]byte(bodyStr), &parsedBody); err != nil {
		t.Fatalf("de-identified JSON bytes body is not valid JSON: %v\nraw=%s", err, bodyStr)
	}
	for _, leaked := range []string{"Acme Holdings Inc.", "alice@northwind.example"} {
		if strings.Contains(bodyStr, leaked) {
			t.Errorf("JSON bytes body leaked %q: %s", leaked, bodyStr)
		}
	}
}

func TestExporterLiveReloadsDeidentifyConfig(t *testing.T) {
	asymptoteobserve.ResetDeidentifierCache()
	t.Cleanup(asymptoteobserve.ResetDeidentifierCache)

	cfgPath := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(cfgPath, []byte(`{"user_mode":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	exp, logPath := newTestExporter(t, func(cfg *Config) {
		cfg.DeidentifyConfig = cfgPath
	})

	// Enable de-identification in config.json AFTER exporter startup.
	if err := os.WriteFile(cfgPath, []byte(`{"user_mode":true,"deidentify":{"enabled":true}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	logs := plog.NewLogs()
	rl := logs.ResourceLogs().AppendEmpty()
	rl.Resource().Attributes().PutStr("service.name", "claude-code")
	rec := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
	rec.Body().SetStr("claude_code.user_prompt")
	rec.Attributes().PutStr("event.name", "user_prompt")
	rec.Attributes().PutStr("session.id", "live-reload-sess")
	rec.Attributes().PutStr("prompt", "Email alice@acme.example about $5,000.")
	if err := exp.consumeLogs(context.Background(), logs); err != nil {
		t.Fatalf("consumeLogs: %v", err)
	}
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "alice@acme.example") || strings.Contains(string(raw), "$5,000") {
		t.Fatalf("live-reloaded exporter leaked PII: %s", string(raw))
	}
}
