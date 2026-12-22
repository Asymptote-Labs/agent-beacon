package forwardfilterprocessor

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"

	"go.opentelemetry.io/collector/consumer/consumertest"
	"go.opentelemetry.io/collector/pdata/pcommon"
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
		name, _ := sent.At(i).Attributes().Get("event.name")
		out[name.Str()] = sent.At(i).Attributes().AsRaw()
	}
	return out
}

// Claude Code's logs reach a metadata forward with everything that says what ran -- tool names,
// durations, decisions, tokens, error categories -- and every text that could hold content replaced,
// the attribute it stood in still there: prompts, replies, tool arguments, API bodies, error
// messages, and what the user typed into a survey.
func TestMetadataForwardRedactsClaudeCodeLogs(t *testing.T) {
	const secret = "deploy with the prod key"
	got := forwardLogs(t, metadataConfig("claude_code"), map[string]any{"service.name": "claude-code"},
		logRecord{"claude_code.user_prompt", map[string]any{"event.name": "user_prompt", "prompt": secret, "prompt_text": secret, "prompt_length": "24", "session.id": "6f1e2b4c-0d3a-4e5f", "prompt.id": "p-1"}},
		logRecord{"claude_code.assistant_response", map[string]any{"event.name": "assistant_response", "response": secret, "response_length": 24}},
		logRecord{"claude_code.tool_result", map[string]any{"event.name": "tool_result", "tool_name": "mcp__github__get_issue", "success": "false", "duration_ms": "12",
			"tool_parameters": `{"full_command":"` + secret + `"}`, "tool_input": `{"command":"` + secret + `"}`, "error": secret, "error_type": "ShellError"}},
		logRecord{"claude_code.tool_decision", map[string]any{"event.name": "tool_decision", "tool_name": "Bash", "decision": "accept", "source": "user_temporary", "tool_parameters": secret}},
		logRecord{"claude_code.api_request_body", map[string]any{"event.name": "api_request_body", "body": secret, "body_length": 24}},
		logRecord{"claude_code.api_request", map[string]any{"event.name": "api_request", "model": "claude-sonnet-5", "input_tokens": 10, "cost_usd": 0.02}},
		logRecord{"claude_code.mcp_server_connection", map[string]any{"event.name": "mcp_server_connection", "status": "failed", "server_name": "github", "error": secret}},
	)
	want := map[string]map[string]any{
		"user_prompt":        {"event.name": "user_prompt", "prompt": "<REDACTED>", "prompt_text": "<REDACTED>", "prompt_length": "24", "session.id": "6f1e2b4c-0d3a-4e5f", "prompt.id": "p-1"},
		"assistant_response": {"event.name": "assistant_response", "response": "<REDACTED>", "response_length": int64(24)},
		"tool_result": {"event.name": "tool_result", "tool_name": "mcp__github__get_issue", "success": "false", "duration_ms": "12",
			"tool_parameters": "<REDACTED>", "tool_input": "<REDACTED>", "error": "<REDACTED>", "error_type": "ShellError"},
		"tool_decision":         {"event.name": "tool_decision", "tool_name": "Bash", "decision": "accept", "source": "user_temporary", "tool_parameters": "<REDACTED>"},
		"api_request_body":      {"event.name": "api_request_body", "body": "<REDACTED>", "body_length": int64(24)},
		"api_request":           {"event.name": "api_request", "model": "claude-sonnet-5", "input_tokens": int64(10), "cost_usd": 0.02},
		"mcp_server_connection": {"event.name": "mcp_server_connection", "status": "failed", "server_name": "github", "error": "<REDACTED>"},
	}
	assertRecords(t, got, want)
}

// Codex's logs keep their usage, which Codex writes as text, and lose the prompt, a tool call's
// arguments and output, and the reply and review rationale it logs only when asked to.
func TestMetadataForwardRedactsCodexLogs(t *testing.T) {
	const secret = "cat ~/.aws/credentials"
	got := forwardLogs(t, metadataConfig("codex_cli", "codex_desktop"), map[string]any{"service.name": "codex-app-server"},
		logRecord{"", map[string]any{"event.name": "codex.user_prompt", "event.timestamp": "2026-12-21T17:35:28.274Z", "prompt": secret, "prompt_length": "22", "conversation.id": "01a299ac-28ec-7472"}},
		logRecord{"", map[string]any{"event.name": "codex.tool_result", "tool_name": "shell", "call_id": "call_1", "arguments": secret, "output": secret, "success": "true", "duration_ms": "52"}},
		logRecord{"", map[string]any{"event.name": "codex.sse_event", "event.kind": "response.completed", "input_token_count": "1200", "model": "gpt-5.5"}},
		logRecord{"", map[string]any{"event.name": "codex.agent_response", "agent.type": "main", "response": secret, "response_length": 22}},
		logRecord{"", map[string]any{"event.name": "codex.guardian_assessment", "risk_level": "high", "outcome": "deny", "rationale": secret}},
	)
	want := map[string]map[string]any{
		"codex.user_prompt":         {"event.name": "codex.user_prompt", "event.timestamp": "2026-12-21T17:35:28.274Z", "prompt": "<REDACTED>", "prompt_length": "22", "conversation.id": "01a299ac-28ec-7472"},
		"codex.tool_result":         {"event.name": "codex.tool_result", "tool_name": "shell", "call_id": "call_1", "arguments": "<REDACTED>", "output": "<REDACTED>", "success": "true", "duration_ms": "52"},
		"codex.sse_event":           {"event.name": "codex.sse_event", "event.kind": "response.completed", "input_token_count": "1200", "model": "gpt-5.5"},
		"codex.agent_response":      {"event.name": "codex.agent_response", "agent.type": "main", "response": "<REDACTED>", "response_length": int64(22)},
		"codex.guardian_assessment": {"event.name": "codex.guardian_assessment", "risk_level": "high", "outcome": "deny", "rationale": "<REDACTED>"},
	}
	assertRecords(t, got, want)
}

// contentValues are the shapes content takes in an attribute: a sentence, one word, a number, a
// command, a path, JSON, and the lists, maps and bytes that hold them.
func contentValues(word string) map[string]any {
	return map[string]any{
		"sentence": word + " to prod", "word": word, "path": "/repo/" + word, "json": `{"q":"` + word + `"}`,
		"list": []any{"ok", word + " now"}, "map": map[string]any{"model": word}, "bytes": []byte(word), "lines": "ok\n" + word,
	}
}

// Nothing a person, a model or a tool wrote leaves a metadata forward, whatever record or attribute
// it is in, whether or not Beacon has heard of either: a new event of a new Codex, an attribute a
// new Claude Code adds to an event it already had, or an unrelated app whose service.name resolves
// to a listed runtime. Under a key that names an id or a measurement, content does not look the part.
func TestMetadataForwardSendsNoContentFromAnyTextPosition(t *testing.T) {
	const word = "launchcode"
	// names are the shapes content takes in a name, which no attribute key vouches for.
	names := map[string]string{
		"sentence": "use the " + word + " now", "word": "部署" + word, "path": "/repo/" + word, "json": `{"q":"` + word + `"}`,
		"list": "[" + word + "]", "map": word + "?", "bytes": word + "\u00a0now", "lines": "ok\n" + word,
	}
	cfg := metadataConfig("claude_code", "codex_cli")
	for _, service := range []string{"claude-code", "codex_exec", "claude-helper"} {
		for _, event := range []string{"user_prompt", "codex.tool_result", "codex.an_event_from_next_year", ""} {
			for _, key := range []string{"prompt", "gen_ai.prompt", "error", "error.message", "an_attribute_from_next_year", "duration_ms", "network.policy.reason"} {
				for shape, value := range contentValues(word) {
					sentence := names[shape]
					attrs := pcommon.NewMap()
					if err := attrs.FromRaw(map[string]any{"event.name": event, key: value}); err != nil {
						t.Fatal(err)
					}

					logs := plog.NewLogs()
					rl := logs.ResourceLogs().AppendEmpty()
					rl.Resource().Attributes().PutStr("service.name", service)
					sl := rl.ScopeLogs().AppendEmpty()
					attrs.CopyTo(sl.Scope().Attributes())
					sl.Scope().SetName(sentence)
					sl.Scope().SetVersion(sentence)
					record := sl.LogRecords().AppendEmpty()
					attrs.CopyTo(record.Attributes())
					record.SetEventName(sentence)
					record.SetSeverityText(sentence)
					if err := record.Body().FromRaw(value); err != nil {
						t.Fatal(err)
					}
					logSink := new(consumertest.LogsSink)
					logProc, err := NewFactory().CreateLogs(context.Background(), processortest.NewNopSettings(componentType), cfg, logSink)
					if err != nil {
						t.Fatal(err)
					}
					if err := logProc.ConsumeLogs(context.Background(), logs); err != nil {
						t.Fatal(err)
					}

					traces := ptrace.NewTraces()
					rs := traces.ResourceSpans().AppendEmpty()
					rs.Resource().Attributes().PutStr("service.name", service)
					ss := rs.ScopeSpans().AppendEmpty()
					attrs.CopyTo(ss.Scope().Attributes())
					ss.Scope().SetName(sentence)
					ss.Scope().SetVersion(sentence)
					sp := ss.Spans().AppendEmpty()
					sp.SetName(sentence)
					sp.Status().SetMessage(word)
					attrs.CopyTo(sp.Attributes())
					spanEvent := sp.Events().AppendEmpty()
					spanEvent.SetName(sentence)
					attrs.CopyTo(spanEvent.Attributes())
					attrs.CopyTo(sp.Links().AppendEmpty().Attributes())
					spanSink := new(consumertest.TracesSink)
					spanProc, err := NewFactory().CreateTraces(context.Background(), processortest.NewNopSettings(componentType), cfg, spanSink)
					if err != nil {
						t.Fatal(err)
					}
					if err := spanProc.ConsumeTraces(context.Background(), traces); err != nil {
						t.Fatal(err)
					}

					if len(logSink.AllLogs()) != 1 || len(spanSink.AllTraces()) != 1 {
						t.Fatalf("%s %s: not forwarded; the test asserts nothing", service, event)
					}
					sentLogs, _ := (&plog.JSONMarshaler{}).MarshalLogs(logSink.AllLogs()[0])
					sentSpans, _ := (&ptrace.JSONMarshaler{}).MarshalTraces(spanSink.AllTraces()[0])
					for signal, sent := range map[string]string{"logs": string(sentLogs), "spans": string(sentSpans)} {
						if strings.Contains(sent, word) || strings.Contains(sent, base64.StdEncoding.EncodeToString([]byte(word))) {
							t.Errorf("%s of %s sent %s in %q of %q:\n%s", signal, service, shape, key, event, sent)
						}
					}
				}
			}
		}
	}
}

// A name is sent when it is written as one, wherever a record carries it, and a trace made of such
// names is sent as it is.
func TestMetadataForwardKeepsNames(t *testing.T) {
	span := ptrace.NewSpan()
	span.SetName("claude_code.llm_request")
	span.Events().AppendEmpty().SetName("gen_ai.request.attempt")
	span.Events().AppendEmpty().SetName("reading the file launch.md")
	redactSpan(span)
	if span.Name() != "claude_code.llm_request" || span.Events().At(0).Name() != "gen_ai.request.attempt" || span.Events().At(1).Name() != "<REDACTED>" {
		t.Fatalf("span %q, events %q and %q", span.Name(), span.Events().At(0).Name(), span.Events().At(1).Name())
	}
	for _, name := range []string{"", "com.anthropic.claude_code.events", "opentelemetry.instrumentation.http", "INFO", "2.1.340"} {
		if got := redactName(name); got != name {
			t.Errorf("name %q sent as %q", name, got)
		}
	}
}

// A body that only names its event says nothing more than event.name does, and is kept; any other
// text body is redacted, one that merely ends like the event's name included.
func TestMetadataForwardKeepsABodyThatNamesTheEvent(t *testing.T) {
	for body, want := range map[string]string{
		"claude_code.user_prompt":      "claude_code.user_prompt",
		"user_prompt":                  "user_prompt",
		"":                             "",
		"Guardian probe comparison":    "<REDACTED>",
		"/repo/secret.user_prompt":     "<REDACTED>",
		"rm -rf /tmp/x.user_prompt":    "<REDACTED>",
		"please deploy\nx.user_prompt": "<REDACTED>",
	} {
		record := plog.NewLogRecord()
		record.Attributes().PutStr("event.name", "user_prompt")
		record.Body().SetStr(body)
		redactLog(record)
		if got := record.Body().Str(); got != want {
			t.Errorf("body %q sent as %q, want %q", body, got, want)
		}
	}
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

// What is redacted does not depend on whose telemetry it is, so any listed runtime's logs, spans and
// metrics are forwarded in metadata mode.
func TestMetadataForwardTakesAnyRuntime(t *testing.T) {
	cfg := metadataConfig("gemini_cli")
	resource := map[string]any{"service.name": "gemini-cli"}
	assertRecords(t, forwardLogs(t, cfg, resource, logRecord{"User prompt. Length: 6.", map[string]any{"event.name": "gemini_cli.user_prompt", "prompt": "secret", "prompt_length": 6}}),
		map[string]map[string]any{"gemini_cli.user_prompt": {"event.name": "gemini_cli.user_prompt", "prompt": "<REDACTED>", "prompt_length": int64(6)}})
	assertRecords(t, forwardSpans(t, cfg, resource, span{name: "llm_call", attrs: map[string]any{"gen_ai.request.model": "gemini-3-pro", "gen_ai.input.messages": "secret"}}),
		map[string]map[string]any{"llm_call": {"gen_ai.request.model": "gemini-3-pro", "gen_ai.input.messages": "<REDACTED>"}})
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

// Claude Code's spans are all forwarded, so a trace stays whole, with their content redacted.
func TestMetadataForwardRedactsClaudeCodeSpans(t *testing.T) {
	const secret = "the contents of .env"
	got := forwardSpans(t, metadataConfig("claude_code"), map[string]any{"service.name": "claude-code"},
		span{name: "claude_code.interaction", attrs: map[string]any{"user_prompt": secret, "user_prompt_length": 20, "new_context": secret}},
		span{name: "claude_code.llm_request", attrs: map[string]any{"model": "claude-sonnet-5", "input_tokens": 10, "system_prompt_preview": secret, "gen_ai.response.finish_reasons": []any{"tool_use"}},
			events: map[string]map[string]any{"gen_ai.request.attempt": {"attempt": 1, "client_request_id": "req-1"}}},
		span{name: "claude_code.tool", attrs: map[string]any{"tool_name": "Read", "file_path": "/repo/.env", "skill_name": "release"},
			events: map[string]map[string]any{"tool.output": {"content": secret}}},
		span{name: "claude_code.tool.execution", attrs: map[string]any{"success": false, "error": secret, "error_class": "Error_ENOENT"}},
		span{name: "claude_code.hook", attrs: map[string]any{"hook_event": "PreToolUse", "hook_name": "PreToolUse:Write", "hook_definitions": secret}},
	)
	finish := got["claude_code.llm_request"]["gen_ai.response.finish_reasons"]
	delete(got["claude_code.llm_request"], "gen_ai.response.finish_reasons")
	if list, ok := finish.([]any); !ok || len(list) != 1 || list[0] != "tool_use" {
		t.Errorf("finish_reasons = %#v, want the list of labels kept", finish)
	}
	want := map[string]map[string]any{
		"claude_code.interaction":                        {"user_prompt": "<REDACTED>", "user_prompt_length": int64(20), "new_context": "<REDACTED>"},
		"claude_code.llm_request":                        {"model": "claude-sonnet-5", "input_tokens": int64(10), "system_prompt_preview": "<REDACTED>"},
		"claude_code.llm_request/gen_ai.request.attempt": {"attempt": int64(1), "client_request_id": "req-1"},
		"claude_code.tool":                               {"tool_name": "Read", "file_path": "<REDACTED>", "skill_name": "release"},
		"claude_code.tool/tool.output":                   {"content": "<REDACTED>"},
		"claude_code.tool.execution":                     {"success": false, "error": "<REDACTED>", "error_class": "Error_ENOENT"},
		"claude_code.hook":                               {"hook_event": "PreToolUse", "hook_name": "PreToolUse:Write", "hook_definitions": "<REDACTED>"},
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
