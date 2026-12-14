package asymptoteobserve

import (
	"encoding/json"
	"reflect"
	"testing"
)

func traceTestEvents() []Event {
	start := shareEventAt("2026-10-01T10:00:00Z", "claude", CollectionMethodHook, "session.started", "session")
	start.Event.ID = "t-start"
	start.Message = "Claude Code session started"
	start.Trace = &TraceInfo{ID: "abc", SpanID: "root"}
	prompt := shareEventAt("2026-10-01T10:00:01Z", "claude", CollectionMethodHook, "prompt.submitted", "prompt")
	prompt.Prompt = &PromptInfo{ID: " p-1 ", Text: "explain the cache"}
	prompt.Content = &ContentInfo{Retention: "full", Included: true}
	prompt.Trace = &TraceInfo{ID: "abc", SpanID: "child", ParentSpanID: "root"}
	reply := shareEventAt("2026-10-01T10:00:02Z", "opencode", CollectionMethodPlugin, "agent.response", "session")
	reply.Event.ID = "t-reply"
	reply.Message = "opencode assistant response captured"
	reply.Model = "claude-sonnet-5-5"
	reply.GenAI = &GenAIInfo{Output: &GenAIOutputInfo{Messages: TextOutputMessages("It memoizes lookups.")},
		Usage: &GenAIUsageInfo{InputTokens: int64Ptr(10), OutputTokens: int64Ptr(4)}}
	reply.Content = &ContentInfo{Retention: "full", Included: true, Redacted: true}
	reply.Branch = "main"
	reply.Raw = map[string]interface{}{"namespace_slug": "acme", "remote_event_count": float64(9)}
	return []Event{start, prompt, reply}
}

func TestTraceEventFromEvent(t *testing.T) {
	events := traceTestEvents()
	te := TraceEventFromEvent(events[1], "line-7", 3)
	if te.ID != "line-7" || te.SourceEventID != "line-7" || te.Number != 3 {
		t.Fatalf("identity = %+v", te)
	}
	if te.Type != "user_message" || te.Actor != "user" || te.PromptID != "p-1" || te.Content == nil || te.Content.Text != "explain the cache" {
		t.Fatalf("prompt = %+v", te)
	}
	if te.Trace == nil || te.Trace.SpanID != "child" || te.Trace.ParentSpanID != "root" {
		t.Fatalf("trace = %+v", te.Trace)
	}
	// OpenCode records the assistant's text as agent.response.
	reply := TraceEventFromEvent(events[2], "", 1)
	if reply.ID != "t-reply" || reply.Type != "agent_message" || reply.Actor != "assistant" || reply.Content.Text != "It memoizes lookups." || reply.Summary != "opencode assistant response captured" {
		t.Fatalf("reply = %+v", reply)
	}
	if reply.Usage == nil || reply.Usage.InputTokens != 10 || reply.Model != "claude-sonnet-5-5" {
		t.Fatalf("usage = %+v, model = %q", reply.Usage, reply.Model)
	}
}

func TestToolFailedProjectsAnErrorType(t *testing.T) {
	// Shaped as the hook adapter writes them: Claude Code's PostToolUseFailure and Cursor's
	// postToolUseFailure, which puts its message under tool.error. Neither carries error.
	for name, line := range map[string]string{
		"claude": `{"timestamp":"2026-10-01T10:00:03Z","event":{"id":"failed-claude","action":"tool.failed","category":"tool","severity":"high"},"harness":{"name":"claude","collection_method":"hook"},"session":{"id":"s"},"message":"Tool execution failed","tool":{"name":"Read","path":"/tmp/missing"}}`,
		"cursor": `{"timestamp":"2026-10-01T10:00:03Z","event":{"id":"failed-cursor","action":"tool.failed","category":"tool","severity":"high"},"harness":{"name":"cursor","collection_method":"hook"},"session":{"id":"s"},"message":"Tool execution failed","tool":{"name":"Read","failure_type":"error","error":"ENOENT"}}`,
	} {
		var event Event
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			t.Fatal(err)
		}
		// A report alone names a failure by its outcome (Outcome), which SetPhaseOf reads.
		te := TraceEventFromEvent(event, "", 1)
		te.SetPhaseOf(TracePhase{Outcome: Outcome("", []Event{event}), Reports: []ReportRef{RefOf(event)}})
		if te.Type != "tool_result" || te.Error == nil || te.Error.Type != ToolFailedErrorType {
			t.Fatalf("%s: type=%q error=%+v, want tool_result with error.type %q", name, te.Type, te.Error, ToolFailedErrorType)
		}
	}

	reported := shareEventAt("2026-10-01T10:00:04Z", "copilot", CollectionMethodPoll, "tool.failed", "tool")
	reported.Error = &ErrorInfo{Type: "mcp_timeout"}
	if te := TraceEventFromEvent(reported, "", 2); te.Error == nil || te.Error.Type != "mcp_timeout" {
		t.Fatalf("reported error = %+v, want mcp_timeout kept", te.Error)
	}

	completed := shareEventAt("2026-10-01T10:00:05Z", "claude", CollectionMethodHook, "tool.completed", "tool")
	if te := TraceEventFromEvent(completed, "", 3); te.Type != "tool_result" || te.Error != nil {
		t.Fatalf("completed: type=%q error=%+v, want tool_result without error", te.Type, te.Error)
	}
}

func TestAssistantActionsRetainTheirAnswerInTraceMessages(t *testing.T) {
	for _, tc := range []struct{ action, category string }{
		{"agent.message", "agent"},
		{"assistant.message", "agent"},
		{"agent.response", "agent"},
		{"agent.response.completed", "agent"},
		{"agent.plan", "agent"},
		{"agent.response.completed", "session"},
	} {
		t.Run(tc.action+"/"+tc.category, func(t *testing.T) {
			event := shareEventAt("2026-10-01T10:00:02Z", "chatgpt_web", CollectionMethodOTLP, tc.action, tc.category)
			event.Event.ID = "answer-event"
			event.Message = "chatgpt_web assistant response completed"
			event.Model = "gpt-5"
			event.GenAI = &GenAIInfo{
				Output: &GenAIOutputInfo{Messages: []interface{}{
					map[string]interface{}{"role": RoleAssistant, "parts": []interface{}{
						map[string]interface{}{"type": GenAIPartTypeText, "content": "The retained answer."},
						map[string]interface{}{"type": GenAIPartTypeReasoning, "content": "Private reasoning."},
					}},
				}},
				Usage: &GenAIUsageInfo{InputTokens: int64Ptr(10), OutputTokens: int64Ptr(4)},
			}
			event.Content = ContentMarker("The retained answer.")
			builder := NewTraceBuilder("browser-answer", event)
			projected := builder.Add(event, TraceEventFromEvent(event, "", 1))
			if projected.Type != "agent_message" || projected.Actor != "assistant" || projected.Content == nil || projected.Content.Text != "The retained answer." {
				t.Fatalf("assistant projection = %+v", projected)
			}
			if projected.ID != event.Event.ID || projected.Action != tc.action || projected.Summary != event.Message || projected.Model != event.Model ||
				projected.Usage == nil || projected.Usage.InputTokens != 10 || projected.Usage.OutputTokens != 4 {
				t.Fatalf("assistant metadata changed = %+v", projected)
			}
			bundle := builder.Bundle(TraceProvenanceV1{})
			messages := TraceMessages(bundle)
			if len(messages) != 1 || messages[0].Role != TraceRoleAssistant || messages[0].Kind != TraceMessageKindAssistant || messages[0].Text != "The retained answer." {
				t.Fatalf("assistant messages = %+v", messages)
			}
			if messages[0].ID != event.Event.ID || messages[0].Model != event.Model || messages[0].TokenUsage == nil || messages[0].TokenUsage.OutputTokens != 4 {
				t.Fatalf("message metadata changed = %+v", messages[0])
			}
			if bundle.Summary.LocalMessageCount != 1 {
				t.Fatalf("message count = %d, want 1", bundle.Summary.LocalMessageCount)
			}
		})
	}
}

func TestTextlessAssistantCompletionDoesNotInventAnAnswer(t *testing.T) {
	for _, category := range []string{"agent", "session"} {
		t.Run(category, func(t *testing.T) {
			event := shareEventAt("2026-10-01T10:00:02Z", "opencode", CollectionMethodPlugin, "agent.response.completed", category)
			event.Event.ID = "textless-completion"
			event.Message = "opencode assistant response completed"
			projected := TraceEventFromEvent(event, "", 1)
			messages := TraceMessages(TraceBundleV1{Events: []TraceEventV1{projected}})
			if len(messages) != 0 {
				t.Fatalf("textless completion invented assistant text: %+v", messages)
			}
		})
	}
}

func TestOpenCodeCompletionKeepsOneAssistantAnswer(t *testing.T) {
	prompt := shareEventAt("2026-10-01T10:00:00Z", "opencode", CollectionMethodPlugin, "prompt.submitted", "prompt")
	prompt.Event.ID = "opencode-prompt"
	prompt.Prompt = &PromptInfo{Text: "Explain the lookup cache."}
	response := shareEventAt("2026-10-01T10:00:01Z", "opencode", CollectionMethodPlugin, "agent.response", "session")
	response.Event.ID = "opencode-answer"
	response.Message = "opencode assistant response captured"
	response.GenAI = &GenAIInfo{Output: &GenAIOutputInfo{Messages: TextOutputMessages("It memoizes lookups.")}}
	completion := shareEventAt("2026-10-01T10:00:02Z", "opencode", CollectionMethodPlugin, "agent.response.completed", "session")
	completion.Event.ID = "opencode-completion"
	completion.Message = "opencode assistant response completed"
	completion.GenAI = &GenAIInfo{Response: &GenAIResponseInfo{ID: "assistant-turn"}, Usage: &GenAIUsageInfo{
		InputTokens: int64Ptr(10), OutputTokens: int64Ptr(4),
	}}
	builder := NewTraceBuilder("opencode-turn", prompt)
	for i, event := range []Event{prompt, response, completion} {
		builder.Add(event, TraceEventFromEvent(event, "", i+1))
	}
	bundle := builder.Bundle(TraceProvenanceV1{})
	if bundle.Summary.LocalMessageCount != 2 || bundle.Summary.EventCount != 3 || bundle.Events[2].Type != "session" {
		t.Fatalf("completion changed message count or lifecycle type: summary=%+v events=%+v", bundle.Summary, bundle.Events)
	}
	// The summary carries no folded token total: a reader with the reports counts it.
	if bundle.Summary.Title != prompt.Prompt.Text || bundle.Summary.Preview != prompt.Prompt.Text || bundle.Summary.TokenUsage != nil {
		t.Fatalf("completion changed title or preview, or a token total was folded: %+v", bundle.Summary)
	}
	messages := TraceMessages(bundle)
	if len(messages) != 2 || messages[0].Role != TraceRoleUser || messages[1].Role != TraceRoleAssistant || messages[1].Text != "It memoizes lookups." {
		t.Fatalf("completion changed the conversation: %+v", messages)
	}
}

func TestMetadataOnlyBrowserCompletionStillCountsAsAnAnswer(t *testing.T) {
	event := shareEventAt("2026-10-01T10:00:02Z", "chatgpt_web", CollectionMethodOTLP, "agent.response.completed", "agent")
	event.Event.ID = "browser-completion"
	event.Message = "chatgpt_web agent.response.completed"
	event.Content = &ContentInfo{Retention: ContentRetentionMetadata}
	builder := NewTraceBuilder("metadata-browser-turn", event)
	projected := builder.Add(event, TraceEventFromEvent(event, "", 1))
	bundle := builder.Bundle(TraceProvenanceV1{})
	if projected.Type != "agent_message" || projected.Actor != "assistant" || bundle.Summary.LocalMessageCount != 1 {
		t.Fatalf("browser completion lost its assistant identity: event=%+v summary=%+v", projected, bundle.Summary)
	}
	if messages := TraceMessages(bundle); len(messages) != 0 {
		t.Fatalf("metadata-only browser completion invented text: %+v", messages)
	}
}

func TestTraceEventTypeKeepsUnrelatedClassifications(t *testing.T) {
	for _, tc := range []struct{ action, category, want string }{
		{"prompt.submitted", "prompt", "user_message"},
		{"agent.reasoning", "agent", "agent_reasoning"},
		{"tool.invoked", "tool", "tool_call"},
		{"tool.completed", "tool", "tool_result"},
		{"command.executed", "command", "command"},
		{"file.read", "file", "file"},
		{"metric.observed", "metric", "other"},
		{"session.ended", "session", "session"},
		{"agent.unknown", "agent", "other"},
		{"AGENT.RESPONSE", "agent", "agent_message"},
		{" agent.response", "agent", "agent_message"},
	} {
		t.Run(tc.action, func(t *testing.T) {
			if got := TraceEventType(Event{Event: EventInfo{Action: tc.action, Category: tc.category}}); got != tc.want {
				t.Fatalf("type = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestNormalizeTraceEvent(t *testing.T) {
	metric := Event{Raw: map[string]interface{}{"metric_name": "claude_code.cost.usage"}}
	NormalizeTraceEvent(&metric)
	if metric.Event.Category != "metric" || metric.Event.Action != "claude_code.cost.usage" {
		t.Fatalf("metric = %+v", metric.Event)
	}
	file := Event{Event: EventInfo{Action: "file.read"}}
	NormalizeTraceEvent(&file)
	if file.Event.Category != "file" {
		t.Fatalf("category = %q", file.Event.Category)
	}
}

func TestTraceBuilderFoldsASummary(t *testing.T) {
	events := traceTestEvents()
	b := NewTraceBuilder("trace:abc", events[0])
	for i, event := range events {
		b.Add(event, TraceEventFromEvent(event, "line", i+10))
	}
	summary := b.Summary()
	if len(b.Events()) != 3 || b.Events()[2].Number != 3 {
		t.Fatalf("events = %+v", b.Events())
	}
	// The lifecycle event opens the trace, the prompt names it.
	if summary.Title != "explain the cache" || summary.Preview != "explain the cache" {
		t.Fatalf("title = %q, preview = %q", summary.Title, summary.Preview)
	}
	if summary.EventCount != 3 || summary.LocalMessageCount != 2 || summary.StartedAt != "2026-10-01T10:00:00Z" || summary.EndedAt != "2026-10-01T10:00:02Z" {
		t.Fatalf("counts = %+v", summary)
	}
	if summary.Trace == nil || summary.Trace.ID != "abc" || summary.Trace.RootSpanID != "root" {
		t.Fatalf("trace = %+v", summary.Trace)
	}
	if !reflect.DeepEqual(summary.Harness.CollectionMethods, []string{"hook", "plugin"}) || summary.Model == nil || summary.Model.Primary != "claude-sonnet-5-5" {
		t.Fatalf("harness = %+v, model = %+v", summary.Harness, summary.Model)
	}
	if summary.TokenUsage != nil {
		t.Fatalf("usage = %+v, want none folded", summary.TokenUsage)
	}
	if summary.Repository == nil || summary.Repository.Branch != "main" || summary.Namespace == nil || summary.Namespace.Slug != "acme" {
		t.Fatalf("repository = %+v, namespace = %+v", summary.Repository, summary.Namespace)
	}
	if summary.Content.Retention != "full" || !summary.Content.HasRedactions {
		t.Fatalf("content = %+v", summary.Content)
	}
	// Remote counts are read; whether the share is behind is the local view's (traceStaleness).
	if summary.RemoteEventCount != 9 || summary.Sharing.State != "local_only" {
		t.Fatalf("sharing = %+v remote %d", summary.Sharing, summary.RemoteEventCount)
	}
	// Summary does not change the builder.
	if again := b.Summary(); !reflect.DeepEqual(again, summary) {
		t.Fatalf("summary changed on a second read:\n%+v\n%+v", again, summary)
	}

	bundle := b.Bundle(TraceProvenanceV1{Source: "test"})
	if bundle.SchemaVersion != TraceSchemaVersion || bundle.ID != "trace:abc" || len(bundle.Events) != 3 || bundle.Range == nil || bundle.Range.TotalEvents != 3 {
		t.Fatalf("bundle = %+v", bundle)
	}
	if len(bundle.Spans) != 2 || bundle.Spans[0].ID != "child" || bundle.Spans[1].ID != "root" || bundle.Spans[1].Name != "Claude Code session started" {
		t.Fatalf("spans = %+v", bundle.Spans)
	}
}

// A builder restored from its saved state continues exactly as one that never stopped, which is
// what the dashboard's history relies on.
func TestTraceBuilderStateRoundTrip(t *testing.T) {
	events := traceTestEvents()
	whole := NewTraceBuilder("trace:abc", events[0])
	for i, event := range events {
		whole.Fold(event, TraceEventFromEvent(event, "", i+1))
	}
	first := NewTraceBuilder("trace:abc", events[0])
	first.Fold(events[0], TraceEventFromEvent(events[0], "", 1))
	data, err := json.Marshal(first.State())
	if err != nil {
		t.Fatal(err)
	}
	var state TraceBuilderState
	if err := json.Unmarshal(data, &state); err != nil {
		t.Fatal(err)
	}
	rest := RestoreTraceBuilder(state)
	for i, event := range events[1:] {
		rest.Fold(event, TraceEventFromEvent(event, "", i+2))
	}
	got, _ := json.Marshal(rest.Summary())
	want, _ := json.Marshal(whole.Summary())
	if string(got) != string(want) {
		t.Fatalf("restored summary differs:\n%s\n%s", got, want)
	}
	if len(rest.Events()) != 0 {
		t.Fatal("Fold kept events")
	}
}

// A session stays one trace across a change to how its harness is spelled: a line an older writer
// stamped under its own spelling names the trace the session's newer lines name, while a trace id
// naming another session is kept as written.
func TestAStampedSessionTraceSurvivesARespelledHarness(t *testing.T) {
	for _, tc := range []struct{ harness, stamped, want string }{
		{"devin", "session:devin:s1", "session:devin-cli:s1"},
		{"MyAgent", "session:MyAgent:s1", "session:myagent:s1"},
		{"", "session:s1", "session::s1"},
		{"claude_code", "session:codex_cli:parent", "session:codex_cli:parent"},
	} {
		event := Event{Harness: HarnessInfo{Name: tc.harness}, Session: &SessionInfo{ID: "s1"}, Trace: &TraceInfo{ID: tc.stamped}}
		if got := TraceProjectionID(event); got != tc.want {
			t.Errorf("harness %q stamped %q: trace = %q, want %q", tc.harness, tc.stamped, got, tc.want)
		}
	}
}

// An event is the kind its writer filed it under before the blocks it carries: an approval names
// what it approved, and an MCP call the path it read, without becoming a command or a file.
func TestEventKindIsTheCategoryBeforeTheBlocks(t *testing.T) {
	for _, tc := range []struct {
		event Event
		want  string
	}{
		{Event{Event: EventInfo{Action: "approval.allowed", Category: "approval"}, Command: &CommandInfo{Command: "ls"}}, EventKindApproval},
		{Event{Event: EventInfo{Action: "mcp.tool_invoked", Category: "mcp"}, File: &FileInfo{Path: "/a"}}, EventKindMCP},
		{Event{Event: EventInfo{Action: "custom.thing"}, Command: &CommandInfo{Command: "ls"}}, EventKindCommand},
	} {
		if got := EventKind(tc.event); got != tc.want {
			t.Errorf("%s: kind = %q, want %q", tc.event.Event.Action, got, tc.want)
		}
	}
}

// A Claude Code prompt queued into a running turn shares prompt.id with the turn's first prompt
// and is distinguished by prompt.message_id (giving it its own prompt action id). TraceMessages
// must keep both prompts rather than collapsing the queued one into the first.
func TestTraceMessagesKeepsQueuedPromptSharingPromptID(t *testing.T) {
	first := Event{
		Timestamp: "2026-12-11T10:00:00Z",
		Harness:   HarnessInfo{Name: HarnessClaudeCode, CollectionMethod: CollectionMethodPoll},
		Session:   &SessionInfo{ID: "s1"},
		Event:     EventInfo{ID: "e1", Action: "prompt.submitted", Category: "prompt"},
		Prompt:    &PromptInfo{ID: "p1", MessageID: "msg-1", Text: "start the build"},
	}
	queued := Event{
		Timestamp: "2026-12-11T10:00:03Z",
		Harness:   HarnessInfo{Name: HarnessClaudeCode, CollectionMethod: CollectionMethodPoll},
		Session:   &SessionInfo{ID: "s1"},
		Event:     EventInfo{ID: "e2", Action: "prompt.submitted", Category: "prompt"},
		Prompt:    &PromptInfo{ID: "p1", MessageID: "msg-2", Text: "also run the linter"},
	}
	first.Action = ActionOf(first)
	queued.Action = ActionOf(queued)
	if first.Action == nil || queued.Action == nil || first.Action.ID == queued.Action.ID {
		t.Fatalf("expected distinct prompt action ids: first=%+v queued=%+v", first.Action, queued.Action)
	}
	bundle := TraceBundleV1{
		Events: []TraceEventV1{
			TraceEventFromEvent(first, "e1", 1),
			TraceEventFromEvent(queued, "e2", 2),
		},
	}
	msgs := TraceMessages(bundle)
	if len(msgs) != 2 {
		t.Fatalf("TraceMessages returned %d messages, want 2 (first + queued): %+v", len(msgs), msgs)
	}
	if msgs[0].Text != "start the build" || msgs[1].Text != "also run the linter" {
		t.Fatalf("prompt texts = [%q, %q], want both preserved", msgs[0].Text, msgs[1].Text)
	}
}
