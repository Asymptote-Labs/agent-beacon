package claudeapibodyprocessor

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"

	"go.opentelemetry.io/collector/component/componenttest"
	"go.opentelemetry.io/collector/consumer/consumertest"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/processor/processortest"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/asymptote-labs/agent-beacon/collector-builder/exporter/beaconjsonexporter/internal/beaconevent"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/textscan"
)

const summarizerBody = `{"model":"m","messages":[{"role":"user","content":[{"type":"text","text":"Web page content:\n---\nPAGE-CANARY\n---"}]}],"system":[{"type":"text","text":"system-private"}]}`

func appendBody(records plog.LogRecordSlice, eventName, querySource, body string) {
	record := records.AppendEmpty()
	record.Body().SetStr("claude_code." + eventName)
	record.Attributes().PutStr("event.name", eventName)
	record.Attributes().PutStr("query_source", querySource)
	record.Attributes().PutStr("body", body)
	record.Attributes().PutStr("body_ref", "/private/body.json")
}

// Every exporter downstream sees what this processor forwards, so what it forwards is the whole
// policy: no API body, no body file path, no conversation, and what Beacon keeps -- the summarizer
// input and the system prompt -- under attributes of their own.
func TestProcessorForwardsOnlyWhatBeaconKeeps(t *testing.T) {
	sink := new(consumertest.LogsSink)
	proc, err := NewFactory().CreateLogs(context.Background(), processortest.NewNopSettings(componentType), &Config{CaptureModelContext: true}, sink)
	if err != nil {
		t.Fatal(err)
	}

	logs := plog.NewLogs()
	records := logs.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords()
	appendBody(records, "api_request_body", "sdk", `{"messages":[{"role":"user","content":"conversation-private"}]}`)
	appendBody(records, "api_response_body", "web_fetch_apply", `{"content":"summary-private"}`)
	appendBody(records, "api_request_body", "web_fetch_apply", summarizerBody)
	prompt := records.AppendEmpty()
	prompt.Body().SetStr("claude_code.user_prompt")
	prompt.Attributes().PutStr("prompt", "user prompt")
	onlyBodies := logs.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords()
	appendBody(onlyBodies, "api_response_body", "sdk", `{"content":"response-private"}`)

	if err := proc.ConsumeLogs(context.Background(), logs); err != nil {
		t.Fatal(err)
	}
	got := sink.AllLogs()
	if len(got) != 1 || got[0].LogRecordCount() != 2 || got[0].ResourceLogs().Len() != 1 {
		t.Fatalf("forwarded %d batches, want one resource with the summarizer request and the prompt", len(got))
	}
	forwarded := got[0].ResourceLogs().At(0).ScopeLogs().At(0).LogRecords()
	summarizer := forwarded.At(0).Attributes()
	for _, key := range []string{"body", "body_ref"} {
		if _, exists := summarizer.Get(key); exists {
			t.Fatalf("forwarded %q", key)
		}
	}
	if input, ok := summarizer.Get("beacon.web_fetch.input"); !ok || !strings.Contains(input.Str(), "PAGE-CANARY") || strings.Contains(input.Str(), "system-private") {
		t.Fatalf("summarizer input = %v, want the user text only", input.AsRaw())
	}
	if system, ok := summarizer.Get(beaconevent.ClaudeSystemPromptAttr); !ok || system.Slice().Len() != 1 || system.Slice().At(0).Map().AsRaw()["text"] != "system-private" {
		t.Fatalf("summarizer system prompt = %v, want its one section", summarizer.AsRaw())
	}
	if forwarded.At(1).Body().Str() != "claude_code.user_prompt" {
		t.Fatalf("the prompt record was not forwarded unchanged")
	}

	empty := plog.NewLogs()
	appendBody(empty.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords(), "api_request_body", "sdk", `{}`)
	if err := proc.ConsumeLogs(context.Background(), empty); err != nil {
		t.Fatal(err)
	}
	if len(sink.AllLogs()) != 1 {
		t.Fatal("a batch with nothing left in it was forwarded")
	}
}

// The default config is an endpoint installed without --claude-capture-model-context. A user who
// turned Claude Code's bodies on themselves gets nothing past the processor, the page included.
func TestProcessorWithoutTheOptInForwardsNoBody(t *testing.T) {
	sink := new(consumertest.LogsSink)
	proc, err := NewFactory().CreateLogs(context.Background(), processortest.NewNopSettings(componentType), NewFactory().CreateDefaultConfig(), sink)
	if err != nil {
		t.Fatal(err)
	}
	logs := plog.NewLogs()
	records := logs.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords()
	appendBody(records, "api_request_body", "web_fetch_apply", summarizerBody)
	prompt := records.AppendEmpty()
	prompt.Body().SetStr("claude_code.user_prompt")

	if err := proc.ConsumeLogs(context.Background(), logs); err != nil {
		t.Fatal(err)
	}
	got := sink.AllLogs()
	if len(got) != 1 || got[0].LogRecordCount() != 1 {
		t.Fatalf("forwarded %d batches, want one holding only the prompt", len(got))
	}
	if body := got[0].ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0).Body().Str(); body != "claude_code.user_prompt" {
		t.Fatalf("forwarded %q, want only the prompt", body)
	}
}

// The processor starts whatever its excerpt_plan holds and logs a plan it cannot use: one not
// written yet as a warning, one it refuses (here a later Beacon's format) as an error, once for
// each change of the file. A page it cuts meanwhile is searched with the plan built into Beacon,
// which the page's scan names.
func TestProcessorStartsAndLogsAnExcerptPlanItCannotUse(t *testing.T) {
	ctx := context.Background()
	core, observed := observer.New(zap.InfoLevel)
	set := processortest.NewNopSettings(componentType)
	set.Logger = zap.New(core)
	path := textscan.PlanPath(t.TempDir())
	sink := new(consumertest.LogsSink)
	proc, err := NewFactory().CreateLogs(ctx, set, &Config{CaptureModelContext: true, ExcerptPlan: path}, sink)
	if err != nil {
		t.Fatal(err)
	}
	if err := proc.Start(ctx, componenttest.NewNopHost()); err != nil {
		t.Fatalf("Start with no plan written: %v", err)
	}
	t.Cleanup(func() { _ = proc.Shutdown(ctx) })
	if n := observed.FilterLevelExact(zapcore.WarnLevel).FilterMessageSnippet("excerpt_plan").Len(); n != 1 {
		t.Fatalf("%d warnings for a plan not written yet, want 1: %v", n, observed.All())
	}

	if err := os.WriteFile(path, []byte(`{"version": 99}`), 0o644); err != nil {
		t.Fatal(err)
	}
	page := strings.Repeat("The build ran the tests and wrote the notes. ", 400)
	body := `{"model":"m","messages":[{"role":"user","content":[{"type":"text","text":"` + page + `"}]}]}`
	for range 2 {
		logs := plog.NewLogs()
		appendBody(logs.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords(), "api_request_body", "web_fetch_apply", body)
		if err := proc.ConsumeLogs(ctx, logs); err != nil {
			t.Fatal(err)
		}
	}
	refused := observed.FilterLevelExact(zapcore.ErrorLevel).FilterMessageSnippet("excerpt_plan").All()
	if len(refused) != 1 || !strings.Contains(fmt.Sprint(refused[0].ContextMap()["error"]), "version 99") {
		t.Fatalf("errors logged %v, want the refused plan once", refused)
	}
	if n := len(sink.AllLogs()); n != 2 {
		t.Fatalf("forwarded %d batches, want both pages", n)
	}
	for _, batch := range sink.AllLogs() {
		attrs := batch.ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0).Attributes()
		scan, ok := attrs.Get(beaconevent.ClaudeWebFetchInputExcerptScanAttr)
		if !ok {
			t.Fatalf("a cut page carries no scan: %v", attrs.AsRaw())
		}
		if plan, _ := scan.Map().Get("plan"); plan.Str() != textscan.BaselinePlan().Short() {
			t.Errorf("page searched with %q, want the plan built into Beacon", plan.Str())
		}
	}
}
