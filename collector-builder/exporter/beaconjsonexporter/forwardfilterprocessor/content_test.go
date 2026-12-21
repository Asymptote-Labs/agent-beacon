package forwardfilterprocessor

import (
	"context"
	"testing"

	"go.opentelemetry.io/collector/consumer/consumertest"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"go.opentelemetry.io/collector/processor/processortest"
)

func metadataConfig(harnesses ...string) *Config {
	return &Config{Harnesses: harnesses, Content: "metadata"}
}

// logRecord is one record the runtime exported: its body and attributes.
type logRecord struct {
	body  string
	attrs map[string]any
}

// forwardLogs runs records from one resource through the processor and returns what it sent, by
// event name: nil for a resource it did not send at all.
func forwardLogs(t *testing.T, cfg *Config, resource map[string]any, records ...logRecord) map[string]map[string]any {
	t.Helper()
	sink := new(consumertest.LogsSink)
	proc, err := NewFactory().CreateLogs(context.Background(), processortest.NewNopSettings(componentType), cfg, sink)
	if err != nil {
		t.Fatal(err)
	}
	logs := plog.NewLogs()
	rl := logs.ResourceLogs().AppendEmpty()
	if err := rl.Resource().Attributes().FromRaw(resource); err != nil {
		t.Fatal(err)
	}
	scope := rl.ScopeLogs().AppendEmpty()
	for _, r := range records {
		record := scope.LogRecords().AppendEmpty()
		record.Body().SetStr(r.body)
		if err := record.Attributes().FromRaw(r.attrs); err != nil {
			t.Fatal(err)
		}
	}
	if err := proc.ConsumeLogs(context.Background(), logs); err != nil {
		t.Fatal(err)
	}
	if len(sink.AllLogs()) == 0 {
		return nil
	}
	out := map[string]map[string]any{}
	sent := sink.AllLogs()[0].ResourceLogs().At(0).ScopeLogs().At(0).LogRecords()
	for i := range sent.Len() {
		out[logName(sent.At(i))] = sent.At(i).Attributes().AsRaw()
	}
	return out
}

// Claude Code's records reach the forward as Claude Code exports them with its prompt, response,
// tool detail, tool content and API body switches off: prompts and replies read <REDACTED>, tool
// parameters, input and error messages are gone, API bodies are not sent, and everything that
// says what ran -- tool names, durations, decisions, tokens, a survey's answer -- is kept.
func TestMetadataForwardSendsClaudeCodeLogsAsItsSwitchesOffWould(t *testing.T) {
	const secret = "deploy with the prod key"
	got := forwardLogs(t, metadataConfig("claude_code"), map[string]any{"service.name": "claude-code"},
		logRecord{"claude_code.user_prompt", map[string]any{"event.name": "user_prompt", "prompt": secret, "prompt_text": secret, "prompt_length": 24, "session.id": "s"}},
		logRecord{"claude_code.assistant_response", map[string]any{"event.name": "assistant_response", "response": secret, "response_length": 24}},
		logRecord{"claude_code.tool_result", map[string]any{"event.name": "tool_result", "tool_name": "Bash", "success": "false", "duration_ms": 12,
			"tool_parameters": `{"full_command":"` + secret + `"}`, "tool_input": `{"command":"` + secret + `"}`, "error": secret, "error_type": "ShellError"}},
		logRecord{"claude_code.tool_decision", map[string]any{"event.name": "tool_decision", "tool_name": "Bash", "decision": "accept", "tool_parameters": secret}},
		logRecord{"claude_code.api_request_body", map[string]any{"event.name": "api_request_body", "body": secret}},
		logRecord{"claude_code.api_response_body", map[string]any{"event.name": "api_response_body", "body": secret}},
		logRecord{"claude_code.api_request", map[string]any{"event.name": "api_request", "model": "claude-sonnet-5", "input_tokens": 10}},
		logRecord{"claude_code.feedback_survey", map[string]any{"event.name": "feedback_survey", "response": "positive"}},
	)
	want := map[string]map[string]any{
		"user_prompt":        {"event.name": "user_prompt", "prompt": "<REDACTED>", "prompt_text": "<REDACTED>", "prompt_length": int64(24), "session.id": "s"},
		"assistant_response": {"event.name": "assistant_response", "response": "<REDACTED>", "response_length": int64(24)},
		"tool_result":        {"event.name": "tool_result", "tool_name": "Bash", "success": "false", "duration_ms": int64(12), "error_type": "ShellError"},
		"tool_decision":      {"event.name": "tool_decision", "tool_name": "Bash", "decision": "accept"},
		"api_request":        {"event.name": "api_request", "model": "claude-sonnet-5", "input_tokens": int64(10)},
		"feedback_survey":    {"event.name": "feedback_survey", "response": "positive"},
	}
	assertRecords(t, got, want)
}

// Codex's records reach the forward as Codex exports them with log_user_prompt off: the prompt reads
// [REDACTED], and a tool call's arguments and output are gone, as Codex leaves them out of its spans.
func TestMetadataForwardSendsCodexLogsAsItsSwitchOffWould(t *testing.T) {
	const secret = "cat ~/.aws/credentials"
	got := forwardLogs(t, metadataConfig("codex_cli", "codex_desktop"), map[string]any{"service.name": "codex-app-server"},
		logRecord{"", map[string]any{"event.name": "codex.user_prompt", "prompt": secret, "prompt_length": "22", "conversation.id": "c"}},
		logRecord{"", map[string]any{"event.name": "codex.tool_result", "tool_name": "shell", "call_id": "call_1", "arguments": secret, "output": secret, "success": "true"}},
		logRecord{"", map[string]any{"event.name": "codex.tool_decision", "tool_name": "shell", "call_id": "call_1", "decision": "approved"}},
	)
	want := map[string]map[string]any{
		"codex.user_prompt":   {"event.name": "codex.user_prompt", "prompt": "[REDACTED]", "prompt_length": "22", "conversation.id": "c"},
		"codex.tool_result":   {"event.name": "codex.tool_result", "tool_name": "shell", "call_id": "call_1", "success": "true"},
		"codex.tool_decision": {"event.name": "codex.tool_decision", "tool_name": "shell", "call_id": "call_1", "decision": "approved"},
	}
	assertRecords(t, got, want)
}

// A full forward, the default, sends every record whole.
func TestFullForwardSendsContent(t *testing.T) {
	prompt := logRecord{"claude_code.user_prompt", map[string]any{"event.name": "user_prompt", "prompt": "fix the build"}}
	for _, content := range []string{"", "full"} {
		got := forwardLogs(t, &Config{Harnesses: []string{"claude_code"}, Content: content}, map[string]any{"service.name": "claude-code"}, prompt)
		if got["user_prompt"]["prompt"] != "fix the build" {
			t.Fatalf("content %q: forwarded %v, want the prompt whole", content, got)
		}
	}
}

// A runtime whose content Beacon cannot tell from its metadata sends only its metrics in a metadata
// forward: its logs and spans could hold anything.
func TestMetadataForwardSendsOnlyMetricsOfAnUnknownRuntime(t *testing.T) {
	cfg := metadataConfig("gemini_cli")
	resource := map[string]any{"service.name": "gemini-cli"}
	if got := forwardLogs(t, cfg, resource, logRecord{"gemini_cli.user_prompt", map[string]any{"prompt": "secret"}}); got != nil {
		t.Fatalf("forwarded Gemini CLI logs in metadata mode: %v", got)
	}
	if got := forwardSpans(t, cfg, resource, span{name: "gemini.turn", attrs: map[string]any{"prompt": "secret"}}); got != nil {
		t.Fatalf("forwarded Gemini CLI spans in metadata mode: %v", got)
	}
	sink := new(consumertest.MetricsSink)
	proc, err := NewFactory().CreateMetrics(context.Background(), processortest.NewNopSettings(componentType), cfg, sink)
	if err != nil {
		t.Fatal(err)
	}
	metrics := pmetric.NewMetrics()
	_ = metrics.ResourceMetrics().AppendEmpty().Resource().Attributes().FromRaw(resource)
	if err := proc.ConsumeMetrics(context.Background(), metrics); err != nil {
		t.Fatal(err)
	}
	if len(sink.AllMetrics()) != 1 {
		t.Fatal("dropped Gemini CLI metrics in metadata mode")
	}
}

type span struct {
	name   string
	attrs  map[string]any
	events map[string]map[string]any
}

// forwardSpans runs spans from one resource through the processor and returns what it sent: each
// span's attributes by span name, and each span event's by "span/event". nil when it sent nothing.
func forwardSpans(t *testing.T, cfg *Config, resource map[string]any, spans ...span) map[string]map[string]any {
	t.Helper()
	sink := new(consumertest.TracesSink)
	proc, err := NewFactory().CreateTraces(context.Background(), processortest.NewNopSettings(componentType), cfg, sink)
	if err != nil {
		t.Fatal(err)
	}
	traces := ptrace.NewTraces()
	rs := traces.ResourceSpans().AppendEmpty()
	if err := rs.Resource().Attributes().FromRaw(resource); err != nil {
		t.Fatal(err)
	}
	scope := rs.ScopeSpans().AppendEmpty()
	for _, s := range spans {
		ps := scope.Spans().AppendEmpty()
		ps.SetName(s.name)
		if err := ps.Attributes().FromRaw(s.attrs); err != nil {
			t.Fatal(err)
		}
		for name, attrs := range s.events {
			event := ps.Events().AppendEmpty()
			event.SetName(name)
			if err := event.Attributes().FromRaw(attrs); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := proc.ConsumeTraces(context.Background(), traces); err != nil {
		t.Fatal(err)
	}
	if len(sink.AllTraces()) == 0 {
		return nil
	}
	out := map[string]map[string]any{}
	sent := sink.AllTraces()[0].ResourceSpans().At(0).ScopeSpans().At(0).Spans()
	for i := range sent.Len() {
		ps := sent.At(i)
		out[ps.Name()] = ps.Attributes().AsRaw()
		for j := range ps.Events().Len() {
			event := ps.Events().At(j)
			out[ps.Name()+"/"+event.Name()] = event.Attributes().AsRaw()
		}
	}
	return out
}

// Claude Code's spans reach the forward as Claude Code exports them with its switches off: the
// interaction's prompt reads <REDACTED>, a request's and a tool's content attributes are gone, the
// tool.output span event is not sent, and the attempt events and counts are kept.
func TestMetadataForwardSendsClaudeCodeSpansAsItsSwitchesOffWould(t *testing.T) {
	const secret = "the contents of .env"
	got := forwardSpans(t, metadataConfig("claude_code"), map[string]any{"service.name": "claude-code"},
		span{name: "claude_code.interaction", attrs: map[string]any{"user_prompt": secret, "user_prompt_length": 20, "new_context": secret}},
		span{name: "claude_code.llm_request", attrs: map[string]any{"model": "claude-sonnet-5", "input_tokens": 10, "new_context": secret,
			"system_reminders": secret, "system_prompt_preview": secret, "user_system_prompt": secret, "response.model_output": secret},
			events: map[string]map[string]any{"gen_ai.request.attempt": {"attempt": 1}}},
		span{name: "claude_code.tool", attrs: map[string]any{"tool_name": "Read", "file_path": "/repo/.env", "full_command": secret, "tool_input": secret, "new_context": secret, "skill_name": "release"},
			events: map[string]map[string]any{"tool.output": {"content": secret, "file_path": "/repo/.env"}}},
		span{name: "claude_code.tool.execution", attrs: map[string]any{"success": false, "error": secret, "error_class": "Error_ENOENT"}},
		span{name: "claude_code.hook", attrs: map[string]any{"hook_event": "PreToolUse", "hook_definitions": secret}},
	)
	want := map[string]map[string]any{
		"claude_code.interaction":                        {"user_prompt": "<REDACTED>", "user_prompt_length": int64(20)},
		"claude_code.llm_request":                        {"model": "claude-sonnet-5", "input_tokens": int64(10)},
		"claude_code.llm_request/gen_ai.request.attempt": {"attempt": int64(1)},
		"claude_code.tool":                               {"tool_name": "Read", "skill_name": "release"},
		"claude_code.tool.execution":                     {"success": false, "error_class": "Error_ENOENT"},
		"claude_code.hook":                               {"hook_event": "PreToolUse"},
	}
	assertRecords(t, got, want)
}

func assertRecords(t *testing.T, got, want map[string]map[string]any) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("forwarded %d records, want %d: %v", len(got), len(want), got)
	}
	for name, attrs := range want {
		sent, ok := got[name]
		if !ok {
			t.Fatalf("did not forward %s: %v", name, got)
		}
		if len(sent) != len(attrs) {
			t.Errorf("%s forwarded %v, want %v", name, sent, attrs)
			continue
		}
		for key, value := range attrs {
			if sent[key] != value {
				t.Errorf("%s.%s = %#v, want %#v", name, key, sent[key], value)
			}
		}
	}
}

// A content value the processor does not know is refused at start, so a typo never sends content.
func TestUnknownContentIsRefused(t *testing.T) {
	for _, content := range []string{"", "full", "Metadata", " metadata "} {
		if err := (&Config{Content: content}).Validate(); err != nil {
			t.Errorf("Validate(%q) = %v", content, err)
		}
	}
	if err := (&Config{Content: "redacted"}).Validate(); err == nil {
		t.Fatal("Validate accepted content: redacted")
	}
}
