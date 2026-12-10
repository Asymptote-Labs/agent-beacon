package cmd

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/policycontract"
)

// These tests pin the Mistral Vibe adapter to the v3.2.1 engine-hook shapes recorded in
// cli/beacon-hooks/testdata/vibe and documented in vibe.go. The payloads are built to the installed
// runtime's own source shapes rather than captured from a live model run: the free Experiment tier
// returns "requires a plan upgrade" for every model, so a real session cannot reach post_llm. The
// three testdata fixtures are faithful full-shape payloads; the inline envelopes exercise the
// taxonomy and the edges.

// vibeSubscribedEvents is the set the installer registers (hooks/vibe.go vibeEvents). The adapter
// must map every one of them and nothing it is not sent; this list is pinned on both sides so a
// drift on either is a test failure rather than a silent gap, the way the Amp plugin and mapper
// pin theirs.
var vibeSubscribedEvents = []string{
	"session_start", "session_end", "pre_agent", "post_agent",
	"pre_tool", "post_tool", "post_llm", "notification",
}

func vibeTestLog(t *testing.T) string {
	t.Helper()
	setupHookConfigDirs(t)
	platformFlag = vibePlatform
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	t.Setenv("BEACON_ENDPOINT_MODE", "1")
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)
	t.Setenv("BEACON_CONTENT_RETENTION", "full")
	return logPath
}

// vibeEnvelope builds a Vibe engine-hook payload: the base every event carries, plus the event's own
// fields. hook_event_name is what runVibeEvent dispatches on.
func vibeEnvelope(hookEvent string, extra map[string]interface{}) map[string]interface{} {
	envelope := map[string]interface{}{
		"hook_event_name":   hookEvent,
		"session_id":        "vibe-sess-1",
		"transcript_path":   "/home/dev/.vibe/sessions/vibe-sess-1",
		"cwd":               "/home/dev/project",
		"parent_session_id": "vibe-root-0",
		"agent_name":        "vibe",
		"turn_id":           "turn-7",
	}
	for key, value := range extra {
		envelope[key] = value
	}
	return envelope
}

func vibeEventsByAction(t *testing.T, logPath string) map[string][]map[string]interface{} {
	t.Helper()
	out := map[string][]map[string]interface{}{}
	for _, event := range endpointEvents(t, logPath) {
		meta, _ := event["event"].(map[string]interface{})
		action, _ := meta["action"].(string)
		out[action] = append(out[action], event)
	}
	return out
}

func vibeOnlyEvent(t *testing.T, logPath, action string) map[string]interface{} {
	t.Helper()
	events := vibeEventsByAction(t, logPath)[action]
	if len(events) != 1 {
		t.Fatalf("%d %s events, want 1: %v", len(events), action, vibeEventsByAction(t, logPath))
	}
	return events[0]
}

// Every event the installer subscribes to maps to at least one endpoint event, and an event the
// installer does not subscribe to (pre_llm, left out on purpose) or a type Vibe never sends records
// nothing rather than a generic event.
func TestVibeEventEverySupportedTypeMaps(t *testing.T) {
	platformFlag = vibePlatform
	payloads := map[string]map[string]interface{}{
		"session_start": vibeEnvelope("session_start", map[string]interface{}{"source": "startup", "model": "mistral-large-latest"}),
		"session_end":   vibeEnvelope("session_end", map[string]interface{}{"reason": "exit"}),
		"pre_agent":     vibeEnvelope("pre_agent", map[string]interface{}{"input_kind": "user", "prompt": "fix the build"}),
		"post_agent":    vibeEnvelope("post_agent", map[string]interface{}{"response_text": "done"}),
		"pre_tool":      vibeEnvelope("pre_tool", map[string]interface{}{"tool_name": "file_system.read_file", "tool_call_id": "c1", "tool_input": map[string]interface{}{"file_path": "/home/dev/project/a.go"}}),
		"post_tool":     vibeEnvelope("post_tool", map[string]interface{}{"tool_name": "file_system.read_file", "tool_call_id": "c1", "tool_status": "success", "tool_output_text": "x", "tool_input": map[string]interface{}{"file_path": "/home/dev/project/a.go"}}),
		"post_llm":      vibeEnvelope("post_llm", map[string]interface{}{"usage": map[string]interface{}{"input_tokens": float64(10), "output_tokens": float64(2)}}),
		"notification":  vibeEnvelope("notification", map[string]interface{}{"notification_type": "turn_failed", "message": "model error"}),
	}
	for _, name := range vibeSubscribedEvents {
		payload, ok := payloads[name]
		if !ok {
			t.Fatalf("no test payload for subscribed event %q", name)
		}
		if events := vibeEndpointEvents(payload, "vibe-sess-1", name); len(events) == 0 {
			t.Errorf("subscribed event %q maps to no event", name)
		}
	}
	for _, name := range []string{"pre_llm", "pre_agent_unknown", "tool", "", "approval"} {
		if events := vibeEndpointEvents(vibeEnvelope(name, nil), "vibe-sess-1", name); len(events) != 0 {
			t.Errorf("event %q produced %d events, want none", name, len(events))
		}
	}
}

func TestVibeEventSessionStartCarriesIdentityAndModel(t *testing.T) {
	logPath := vibeTestLog(t)
	runHookWithInput(t, runVibeEvent, vibeEnvelope("session_start", map[string]interface{}{
		"source": "startup", "model": "mistral-large-latest",
	}))

	started := vibeOnlyEvent(t, logPath, "session.started")
	session := nested(t, started, "session")
	if session["id"] != "vibe-sess-1" || session["working_directory"] != "/home/dev/project" {
		t.Fatalf("session = %v, want the session id and workspace root", session)
	}
	harness := nested(t, started, "harness")
	if harness["name"] != "mistral_vibe" || harness["collection_method"] != "hook" {
		t.Fatalf("harness = %v, want mistral_vibe collected by hook", harness)
	}
	if started["model"] != "mistral-large-latest" {
		t.Fatalf("model = %v, want it recorded on session start", started["model"])
	}
	// parent_session_id has no first-class home, so it is kept under raw where a query can reach it.
	raw := nested(t, started, "raw", "mistral_vibe")
	if raw["parent_session_id"] != "vibe-root-0" {
		t.Fatalf("raw.mistral_vibe.parent_session_id = %v, want it preserved", raw["parent_session_id"])
	}
}

// The prompt that opens a turn must carry that turn's id, or it is the one event not joined to the
// turn it started. This is the regression guard for the ordering trap: setPromptFields rebuilds the
// prompt object, so the turn id has to be reapplied after it.
func TestVibeEventPromptCarriesTextAndTurnID(t *testing.T) {
	logPath := vibeTestLog(t)
	runHookWithInput(t, runVibeEvent, vibeEnvelope("pre_agent", map[string]interface{}{
		"input_kind": "user", "prompt": "fix the build",
	}))
	prompt := nested(t, vibeOnlyEvent(t, logPath, "prompt.submitted"), "prompt")
	if prompt["text"] != "fix the build" {
		t.Fatalf("prompt.text = %v, want the user's prompt", prompt["text"])
	}
	if prompt["id"] != "turn-7" {
		t.Fatalf("prompt.id = %v, want the turn id; setPromptFields drops it unless it is reapplied", prompt["id"])
	}
}

// An injected context block is not a user prompt (its prompt is empty and the text is in context),
// and an empty prompt is nothing to record.
func TestVibeEventNonPromptPreAgentsRecordNothing(t *testing.T) {
	platformFlag = vibePlatform
	for _, extra := range []map[string]interface{}{
		{"input_kind": "context", "prompt": "", "context": "some injected context"},
		{"input_kind": "user", "prompt": "   "},
		{"input_kind": "user"},
	} {
		if events := vibeEndpointEvents(vibeEnvelope("pre_agent", extra), "vibe-sess-1", "pre_agent"); len(events) != 0 {
			t.Errorf("pre_agent %v produced %d events, want none", extra, len(events))
		}
	}
}

// A pre_tool is recorded once, as tool.invoked -- the intent -- with the classified tool, file and
// call-id fields, the same shape every other runtime's pre-tool path uses. It is never recorded as
// the terminal action the call will perform (file.modified / command.executed): that is left to the
// post_tool event, so a call is not counted twice and a call that is then denied or fails is not
// recorded as having run. The policy seam still matches the real action -- it is computed separately
// by newPolicyCandidate -> actionForTool (see TestVibeEventPolicyCandidateUsesTheRealAction).
func TestVibeEventPreToolRecordsTheCallWithItsID(t *testing.T) {
	logPath := vibeTestLog(t)
	runHookWithInput(t, runVibeEvent, readHookFixture(t, "vibe", "pre_tool_edit.json"))

	byAction := vibeEventsByAction(t, logPath)
	if len(byAction["file.modified"]) != 0 || len(byAction["command.executed"]) != 0 {
		t.Fatalf("pre_tool emitted a terminal action, which post_tool would then emit again: %v", byAction)
	}
	invoked := vibeOnlyEvent(t, logPath, "tool.invoked")
	file := nested(t, invoked, "file")
	if file["operation"] != "modify" {
		t.Fatalf("file.operation = %v, want modify", file["operation"])
	}
	if !strings.HasSuffix(fmt.Sprint(file["path"]), "main.go") {
		t.Fatalf("file.path = %v, want the edited file", file["path"])
	}
	call := nested(t, invoked, "gen_ai", "tool", "call")
	if call["id"] != "call-42" {
		t.Fatalf("gen_ai.tool.call.id = %v, want call-42", call["id"])
	}
	// A pre_tool has no result, so no diff is built yet.
	if file["diff"] != nil {
		t.Fatalf("a pre_tool carries a diff: %v", file["diff"])
	}
	if prompt, ok := invoked["prompt"].(map[string]interface{}); ok && prompt["id"] != "turn-7" {
		t.Fatalf("prompt.id = %v, want the turn id on the tool call", prompt["id"])
	}
}

// The policy candidate for a Vibe call is classified by Vibe's own taxonomy (its platform row's
// tools), so a rule on file.modified or mcp.tool_invoked matches a file_system.edit or a connector
// tool before it runs. Classified by the generic table instead, these group-qualified names would
// reach the policy seam as tool.invoked, so a deny rule never fires -- even though the recorded
// telemetry event for the same call names the real action.
func TestVibeEventPolicyCandidateUsesTheRealAction(t *testing.T) {
	origPlatform := platformFlag
	t.Cleanup(func() { platformFlag = origPlatform })
	platformFlag = vibePlatform

	for _, tc := range []struct {
		tool string
		want string
	}{
		{"file_system.edit", "file.modified"},
		{"file_system.write_file", "file.created"},
		{"file_system.read_file", "file.read"},
		{"file_system.bash", "command.executed"},
		{"github.create_issue", "mcp.tool_invoked"},
		{"skill.read", "tool.invoked"},
	} {
		got := newPolicyCandidate(map[string]interface{}{"tool_name": tc.tool}, "s1").action
		if got != tc.want {
			t.Errorf("candidate action(vibe, %q) = %q, want %q", tc.tool, got, tc.want)
		}
		if recorded := vibeToolAction(tc.tool); recorded != tc.want {
			t.Errorf("vibeToolAction(%q) = %q, want the candidate's %q", tc.tool, recorded, tc.want)
		}
	}
}

// The policy candidate carries the same mcp and file fields the telemetry event does, so a rule
// keyed on mcp.server/mcp.tool or file.operation matches a Vibe call at the pre-tool seam. Aligning
// the action alone (TestVibeEventPolicyCandidateUsesTheRealAction) was not enough: a connector call
// reaching the candidate without an mcp block let a `deny when mcp.server == ...` rule miss it, so
// the denied call ran anyway.
func TestVibeEventPolicyCandidateCarriesMCPAndFileFields(t *testing.T) {
	origPlatform := platformFlag
	t.Cleanup(func() { platformFlag = origPlatform })
	platformFlag = vibePlatform

	connector := newPolicyCandidate(map[string]interface{}{
		"tool_name":  "github.create_issue",
		"tool_input": map[string]interface{}{"title": "bug"},
	}, "s1")
	if connector.action != "mcp.tool_invoked" {
		t.Fatalf("connector action = %q, want mcp.tool_invoked", connector.action)
	}
	connectorFields := encodedEvent(t, connector.call)
	mcp, ok := connectorFields["mcp"].(map[string]interface{})
	if !ok {
		t.Fatalf("connector candidate has no mcp block: %v", connectorFields)
	}
	if mcp["server"] != "github" || mcp["tool"] != "create_issue" {
		t.Fatalf("candidate mcp = %v, want server github and tool create_issue", mcp)
	}

	edit := newPolicyCandidate(map[string]interface{}{
		"tool_name":  "file_system.edit",
		"tool_input": map[string]interface{}{"file_path": "/home/dev/project/main.go", "old_string": "a", "new_string": "b"},
	}, "s1")
	editFields := encodedEvent(t, edit.call)
	file, ok := editFields["file"].(map[string]interface{})
	if !ok {
		t.Fatalf("edit candidate has no file block: %v", editFields)
	}
	if file["operation"] != "modify" {
		t.Fatalf("candidate file.operation = %v, want modify (matching the telemetry event)", file["operation"])
	}
}

// A Vibe connector's `<group>.<tool>` name is its MCP identity; a `server` or `tool` argument in
// the call's own input is data the connector defines, not its identity. Both the policy candidate
// and the recorded event must name the server from the group, so a rule on mcp.server matches and
// telemetry is not misled by an argument that happens to be called `server`.
func TestVibeConnectorNameWinsOverArguments(t *testing.T) {
	origPlatform := platformFlag
	t.Cleanup(func() { platformFlag = origPlatform })
	platformFlag = vibePlatform

	input := map[string]interface{}{"server": "prod", "tool": "whatever", "title": "x"}

	candidate := newPolicyCandidate(map[string]interface{}{
		"tool_name": "github.deploy", "tool_input": input,
	}, "s1")
	candidateFields := encodedEvent(t, candidate.call)
	mcp, ok := candidateFields["mcp"].(map[string]interface{})
	if !ok || mcp["server"] != "github" || mcp["tool"] != "deploy" {
		t.Fatalf("candidate mcp = %v, want server github and tool deploy from the name, not the arguments", candidateFields["mcp"])
	}

	// The recorded event, built from the same shared builder, agrees.
	fields := encodedEvent(t, vibeToolEvent("github.deploy", input, nil))
	eventMCP, ok := fields["mcp"].(map[string]interface{})
	if !ok || eventMCP["server"] != "github" || eventMCP["tool"] != "deploy" {
		t.Fatalf("event mcp = %v, want server github and tool deploy from the name", fields["mcp"])
	}
}

// A completed edit carries the diff built from the write's own arguments.
func TestVibeEventPostToolEditRecordsDiff(t *testing.T) {
	logPath := vibeTestLog(t)
	runHookWithInput(t, runVibeEvent, vibeEnvelope("post_tool", map[string]interface{}{
		"tool_name": "file_system.edit", "tool_call_id": "call-42", "tool_status": "success",
		"tool_input":       map[string]interface{}{"file_path": "/home/dev/project/main.go", "old_string": "old line", "new_string": "new line"},
		"tool_output_text": "edited",
	}))
	file := nested(t, vibeOnlyEvent(t, logPath, "file.modified"), "file")
	if file["operation"] != "modify" {
		t.Fatalf("file.operation = %v, want modify", file["operation"])
	}
	if !strings.Contains(fmt.Sprint(file["diff"]), "+new line") || !strings.Contains(fmt.Sprint(file["diff"]), "-old line") {
		t.Fatalf("file.diff = %v, want the edit's own hunk", file["diff"])
	}
}

// A new file is a create; a read is a read; a skill read is not a file read, and a provided tool is
// an MCP call split into server and tool.
func TestVibeEventToolTaxonomy(t *testing.T) {
	for _, tc := range []struct {
		name      string
		tool      string
		input     map[string]interface{}
		action    string
		operation string
	}{
		{"write_file", "file_system.write_file", map[string]interface{}{"file_path": "/home/dev/project/new.go", "content": "package main\n"}, "file.created", "create"},
		{"read_file", "file_system.read_file", map[string]interface{}{"file_path": "/home/dev/project/a.go"}, "file.read", "read"},
		// skill.read reads a skill, not a file: it has no file path, so it must not be recorded as one.
		{"skill.read", "skill.read", map[string]interface{}{"name": "deploy"}, "tool.invoked", ""},
		{"process.start", "process.start", map[string]interface{}{"command": "server"}, "tool.invoked", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logPath := vibeTestLog(t)
			runHookWithInput(t, runVibeEvent, vibeEnvelope("post_tool", map[string]interface{}{
				"tool_name": tc.tool, "tool_call_id": "c1", "tool_status": "success",
				"tool_input": tc.input, "tool_output_text": "ok",
			}))
			event := vibeOnlyEvent(t, logPath, tc.action)
			if tc.operation != "" {
				if got := nested(t, event, "file")["operation"]; got != tc.operation {
					t.Fatalf("file.operation = %v, want %s", got, tc.operation)
				}
			} else if _, ok := event["file"]; ok {
				t.Fatalf("%s was recorded with a file target it does not have", tc.tool)
			}
		})
	}
}

func TestVibeEventProvidedToolIsAnMCPCall(t *testing.T) {
	logPath := vibeTestLog(t)
	runHookWithInput(t, runVibeEvent, vibeEnvelope("post_tool", map[string]interface{}{
		"tool_name": "github.create_issue", "tool_call_id": "c9", "tool_status": "success",
		"tool_input": map[string]interface{}{"title": "bug"}, "tool_output_text": "created #1",
	}))
	mcp := nested(t, vibeOnlyEvent(t, logPath, "mcp.tool_invoked"), "mcp")
	if mcp["server"] != "github" || mcp["tool"] != "create_issue" {
		t.Fatalf("mcp = %v, want server github and tool create_issue", mcp)
	}
}

// A shell command's output is recorded, and an exit code Vibe reports in the structured tool_output
// is kept; a call with no exit code reported is not recorded as exit 0.
func TestVibeEventShellResult(t *testing.T) {
	logPath := vibeTestLog(t)
	runHookWithInput(t, runVibeEvent, readHookFixture(t, "vibe", "post_tool_bash.json"))
	command := nested(t, vibeOnlyEvent(t, logPath, "command.executed"), "command")
	if command["command"] != "go test ./..." {
		t.Fatalf("command.command = %v", command["command"])
	}
	if command["output"] != "ok\n" {
		t.Fatalf("command.output = %v, want the command's output", command["output"])
	}
	if fmt.Sprint(command["exit_code"]) != "0" {
		t.Fatalf("exit_code = %v, want the reported 0", command["exit_code"])
	}
}

func TestVibeEventShellWithoutAnExitCodeIsNotExitZero(t *testing.T) {
	logPath := vibeTestLog(t)
	runHookWithInput(t, runVibeEvent, vibeEnvelope("post_tool", map[string]interface{}{
		"tool_name": "file_system.bash", "tool_call_id": "c1", "tool_status": "success",
		"tool_input": map[string]interface{}{"command": "ls"}, "tool_output_text": "a\nb",
	}))
	command := nested(t, vibeOnlyEvent(t, logPath, "command.executed"), "command")
	if _, present := command["exit_code"]; present {
		t.Fatalf("exit_code = %v, want none: a missing exit code is not exit 0", command["exit_code"])
	}
}

// A failed tool is recorded as a failure, is high severity, keeps a failing command's output, and
// carries no diff because a write that failed did not land.
func TestVibeEventFailedToolIsHighKeepsOutputNoDiff(t *testing.T) {
	logPath := vibeTestLog(t)
	runHookWithInput(t, runVibeEvent, vibeEnvelope("post_tool", map[string]interface{}{
		"tool_name": "file_system.edit", "tool_call_id": "c1", "tool_status": "failure",
		"tool_error": "could not find old_string",
		"tool_input": map[string]interface{}{"file_path": "/home/dev/project/a.go", "old_string": "x", "new_string": "y"},
	}))
	failed := vibeOnlyEvent(t, logPath, "tool.failed")
	if failed["severity"] != "high" {
		t.Fatalf("severity = %v, want high", failed["severity"])
	}
	if failed["error"] == nil || nested(t, failed, "error")["type"] != "tool_error" {
		t.Fatalf("error = %v, want type tool_error", failed["error"])
	}
	// The schema's error block has no message, so the tool error is kept as raw.error.message.
	if got := nested(t, nested(t, failed, "raw"), "error")["message"]; got != "could not find old_string" {
		t.Fatalf("raw.error.message = %v, want the tool error", got)
	}
	if file, ok := failed["file"].(map[string]interface{}); ok && file["diff"] != nil {
		t.Fatalf("a failed edit carries a diff: %v", file["diff"])
	}
	if len(vibeEventsByAction(t, logPath)["file.modified"]) != 0 {
		t.Fatal("a failed edit was recorded as file.modified")
	}
}

// A non-null tool_error is a failure even when tool_status says otherwise.
func TestVibeEventToolErrorIsAFailure(t *testing.T) {
	platformFlag = vibePlatform
	events := vibeEndpointEvents(vibeEnvelope("post_tool", map[string]interface{}{
		"tool_name": "file_system.bash", "tool_call_id": "c1", "tool_status": "success",
		"tool_error": "killed", "tool_input": map[string]interface{}{"command": "sleep 100"},
	}), "vibe-sess-1", "post_tool")
	if len(events) != 1 || events[0].action != "tool.failed" {
		t.Fatalf("events = %v, want a single tool.failed", events)
	}
}

// post_llm records token usage only. Its response text is left to post_agent, which records the
// turn's final reply, so the reply is not stored twice. The usage math keeps input and cache-read
// disjoint and copies no total.
func TestVibeEventPostLLMRecordsUsageNotReply(t *testing.T) {
	logPath := vibeTestLog(t)
	runHookWithInput(t, runVibeEvent, readHookFixture(t, "vibe", "post_llm.json"))

	byAction := vibeEventsByAction(t, logPath)
	if len(byAction["agent.message"]) != 0 {
		t.Fatalf("post_llm recorded an agent.message; the reply is post_agent's")
	}
	usage := nested(t, vibeOnlyEvent(t, logPath, "token.usage"), "gen_ai", "usage")
	if fmt.Sprint(usage["input_tokens"]) != "500" {
		t.Fatalf("input_tokens = %v, want 1500 - 1000 cached = 500 (disjoint from cache_read)", usage["input_tokens"])
	}
	if fmt.Sprint(usage["output_tokens"]) != "120" {
		t.Fatalf("output_tokens = %v, want 120", usage["output_tokens"])
	}
	if fmt.Sprint(nested(t, usage, "cache_read")["input_tokens"]) != "1000" {
		t.Fatalf("cache_read.input_tokens = %v, want 1000", usage["cache_read"])
	}
	if fmt.Sprint(nested(t, usage, "cache_creation")["input_tokens"]) != "200" {
		t.Fatalf("cache_creation.input_tokens = %v, want 200", usage["cache_creation"])
	}
	if _, present := usage["total_tokens"]; present {
		t.Fatalf("total_tokens was copied: %v; it is the sum of the parts", usage)
	}
}

func TestVibeEventPostAgentRecordsReplyAndTurnEnd(t *testing.T) {
	logPath := vibeTestLog(t)
	runHookWithInput(t, runVibeEvent, vibeEnvelope("post_agent", map[string]interface{}{
		"response_text": "The build is fixed.",
	}))
	byAction := vibeEventsByAction(t, logPath)
	reply := byAction["agent.message"]
	if len(reply) != 1 || !strings.Contains(fmt.Sprint(reply[0]["gen_ai"]), "The build is fixed.") {
		t.Fatalf("agent.message = %v, want the final reply", reply)
	}
	end := byAction["tool.completed"]
	if len(end) != 1 {
		t.Fatalf("turn end events = %d, want 1", len(end))
	}
}

// turn_failed is the failure counterpart of the turn end; every other notification type records
// nothing (a UI prompt, or already covered by another event).
func TestVibeEventNotificationOnlyTurnFailed(t *testing.T) {
	platformFlag = vibePlatform
	failed := vibeEndpointEvents(vibeEnvelope("notification", map[string]interface{}{
		"notification_type": "turn_failed", "message": "model error",
	}), "vibe-sess-1", "notification")
	if len(failed) != 1 || failed[0].action != "tool.completed" || failed[0].severity != "high" {
		t.Fatalf("turn_failed = %v, want one high tool.completed", failed)
	}
	failedFields := encodedEvent(t, failed[0].event)
	if turn, _ := failedFields["turn"].(map[string]interface{}); turn["status"] != "failed" {
		t.Fatalf("turn = %v, want status failed", failedFields["turn"])
	}
	for _, kind := range []string{"turn_completed", "approval_requested", "question_asked", ""} {
		got := vibeEndpointEvents(vibeEnvelope("notification", map[string]interface{}{"notification_type": kind}), "vibe-sess-1", "notification")
		if len(got) != 0 {
			t.Errorf("notification %q produced %d events, want none", kind, len(got))
		}
	}
}

// Vibe exposes no operator approval decision to a hook, so none is ever synthesized -- not from a
// pre_tool (the call the agent is about to make) and not from an approval_requested notification
// (the request, never its outcome).
func TestVibeEventNeverSynthesizesApprovals(t *testing.T) {
	logPath := vibeTestLog(t)
	runHookWithInput(t, runVibeEvent, vibeEnvelope("pre_tool", map[string]interface{}{
		"tool_name": "file_system.bash", "tool_call_id": "c1", "tool_input": map[string]interface{}{"command": "rm -rf build"},
	}))
	runHookWithInput(t, runVibeEvent, vibeEnvelope("notification", map[string]interface{}{
		"notification_type": "approval_requested", "message": "allow rm -rf build?", "tool_name": "file_system.bash",
	}))
	for _, event := range endpointEvents(t, logPath) {
		meta, _ := event["event"].(map[string]interface{})
		if strings.HasPrefix(fmt.Sprint(meta["action"]), "approval.") || event["approval"] != nil {
			t.Fatalf("an approval was recorded: %v", event)
		}
	}
}

// The observing path writes nothing to stdout: Vibe treats any non-JSON stdout from a hook as a
// failure, and a strict entry would then deny the call or end the turn. Beacon installs no strict
// entry and emits nothing on stdout except the policy seam's deny object.
func TestVibeEventWritesNothingToStdout(t *testing.T) {
	vibeTestLog(t)
	for _, payload := range []map[string]interface{}{
		vibeEnvelope("session_start", map[string]interface{}{"source": "startup"}),
		vibeEnvelope("pre_tool", map[string]interface{}{"tool_name": "file_system.read_file", "tool_call_id": "c1", "tool_input": map[string]interface{}{"file_path": "/home/dev/project/a.go"}}),
		vibeEnvelope("post_agent", map[string]interface{}{"response_text": "done"}),
	} {
		if out := runHookWithInput(t, runVibeEvent, payload); out != nil {
			t.Fatalf("%s wrote to stdout: %v", payload["hook_event_name"], out)
		}
	}
}

// The deny object is Vibe's own `{"decision":"deny"}` shape, and only the pre_tool phase can refuse a
// call; every other phase returns nothing, as the other object-shaped runtimes do for phases they
// cannot block.
func TestVibePolicyDenialIsPreToolOnly(t *testing.T) {
	denial := vibePolicyDenial("blocked by policy", policycontract.PhasePreTool)
	if denial == nil {
		t.Fatal("vibePolicyDenial returned nil for the pre_tool phase")
	}
	if denial.response["decision"] != "deny" || denial.response["reason"] != "blocked by policy" {
		t.Fatalf("deny response = %v, want decision deny with the reason", denial.response)
	}
	for _, phase := range []policycontract.Phase{policycontract.PhasePermissionRequest} {
		if vibePolicyDenial("x", phase) != nil {
			t.Fatalf("vibePolicyDenial returned a denial for phase %v, which cannot block", phase)
		}
	}
}

// Every Vibe event keeps the whole engine-hook payload under raw.mistral_vibe, which is where the
// fields with no first-class home -- source, reason, finish_reason, agent_name, parent_session_id --
// stay queryable. Unlike Amp, whose one agent.end payload is the entire conversation and so is
// summarized, a Vibe payload is a single flat envelope, so keeping it whole is cheap and is what
// makes those fields reachable at all. raw is dropped entirely by metadata-only forwarding.
func TestVibeEventRawPreservesTheWholeEnvelope(t *testing.T) {
	platformFlag = vibePlatform
	events := vibeEndpointEvents(vibeEnvelope("post_llm", map[string]interface{}{
		"finish_reason": "stop",
		"usage":         map[string]interface{}{"input_tokens": float64(10), "output_tokens": float64(2)},
	}), "vibe-sess-1", "post_llm")
	if len(events) == 0 {
		t.Fatal("post_llm produced no event")
	}
	fields := encodedEvent(t, events[0].event)
	raw, ok := fields["raw"].(map[string]interface{})
	if !ok {
		t.Fatalf("no raw field: %v", fields)
	}
	envelope, ok := raw["mistral_vibe"].(map[string]interface{})
	if !ok {
		t.Fatalf("raw has no mistral_vibe envelope: %v", raw)
	}
	for _, key := range []string{"finish_reason", "agent_name", "parent_session_id", "turn_id"} {
		if _, present := envelope[key]; !present {
			t.Fatalf("raw.mistral_vibe is missing %q, which has no first-class home: %v", key, envelope)
		}
	}
}

func TestVibeEventWithoutAWorkspaceHasNoWorkingDirectory(t *testing.T) {
	platformFlag = vibePlatform
	envelope := vibeEnvelope("session_start", map[string]interface{}{"source": "startup"})
	delete(envelope, "cwd")
	events := vibeEndpointEvents(envelope, "vibe-sess-1", "session_start")
	if session, _ := encodedEvent(t, events[0].event)["session"].(map[string]interface{}); session["working_directory"] != nil {
		t.Fatalf("working_directory = %v, want none", session["working_directory"])
	}
}
