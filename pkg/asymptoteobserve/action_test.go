package asymptoteobserve

import (
	"encoding/json"
	"strings"
	"testing"
)

func actionEvent(harness, method, action, session string) Event {
	e := NewEvent(NewEventOptions{Action: action, Harness: HarnessInfo{Name: harness, CollectionMethod: method}})
	if session != "" {
		e.Session = &SessionInfo{ID: session}
	}
	return e
}

func withActionCall(e Event, id string) Event {
	e.GenAI = &GenAIInfo{Tool: &GenAIToolInfo{Call: &GenAIToolCallInfo{ID: id}}}
	return e
}

func withRequest(e Event, id string, usage bool) Event {
	if e.GenAI == nil {
		e.GenAI = &GenAIInfo{}
	}
	e.GenAI.Response = &GenAIResponseInfo{ID: id}
	if usage {
		input := int64(10)
		e.GenAI.Usage = &GenAIUsageInfo{InputTokens: &input}
	}
	return e
}

func actionID(t *testing.T, e Event) string {
	t.Helper()
	a := ActionOf(e)
	if a == nil {
		return ""
	}
	return a.ID
}

// Issue #1394 and its kin: one Claude Code prompt, tool call or model request reported by the
// hook, the OTLP export and the transcript sync is one action on all three, however differently
// each path describes it.
func TestActionOfNamesOneClaudeActionAlikeOnEveryPath(t *testing.T) {
	hookPrompt := actionEvent("claude_code", CollectionMethodHook, "prompt.submitted", "s1")
	hookPrompt.Session.WorkingDirectory = "/repo"
	hookPrompt.Prompt = &PromptInfo{ID: "p-1", Text: "fix it"}
	hookPrompt.Message = "Prompt submitted to agent"
	otlpPrompt := actionEvent("Claude Code", CollectionMethodOTLP, "prompt.submitted", "s1")
	otlpPrompt.Prompt = &PromptInfo{ID: "p-1"}
	otlpPrompt.Message = "claude_code.user_prompt"
	syncPrompt := actionEvent("claude_code", CollectionMethodPoll, "prompt.submitted", "s1")
	syncPrompt.Prompt = &PromptInfo{ID: "p-1", Text: "<ide_opened_file>x</ide_opened_file>\nfix it"}

	pre := withActionCall(actionEvent("claude_code", CollectionMethodHook, "tool.invoked", "s1"), "toolu_1")
	pre.Message = "Tool invocation observed"
	post := withActionCall(actionEvent("claude_code", CollectionMethodHook, "command.executed", "s1"), "toolu_1")
	post.Command = &CommandInfo{Command: "go test ./...", Output: "ok"}
	otlpResult := withActionCall(actionEvent("claude_code", CollectionMethodOTLP, "command.executed", "s1"), "toolu_1")
	syncResult := withActionCall(actionEvent("claude_code", CollectionMethodPoll, "tool.completed", "s1"), "toolu_1")

	otlpRequest := withRequest(actionEvent("claude_code", CollectionMethodOTLP, "session.activity", "s1"), "req_1", true)
	syncRequest := withRequest(actionEvent("claude_code", CollectionMethodPoll, "token.usage", "s1"), "req_1", true)
	// A forked session replays the request it copied under a new session id: still one request.
	forkRequest := withRequest(actionEvent("claude_code", CollectionMethodPoll, "token.usage", "s2-fork"), "req_1", true)
	// The export's assistant_response and the transcript's joined text blocks report one request's
	// reply whole; a fork's copy is the same reply.
	otlpReply := withRequest(actionEvent("claude_code", CollectionMethodOTLP, "agent.message", "s1"), "req_1", false)
	syncReply := withRequest(actionEvent("claude_code", CollectionMethodPoll, "agent.message", "s1"), "req_1", false)
	forkReply := withRequest(actionEvent("claude_code", CollectionMethodPoll, "agent.message", "s2-fork"), "req_1", false)

	for name, group := range map[string][]Event{
		"prompt":        {hookPrompt, otlpPrompt, syncPrompt},
		"tool call":     {pre, post, otlpResult, syncResult},
		"model request": {otlpRequest, syncRequest, forkRequest},
		"reply":         {otlpReply, syncReply, forkReply},
	} {
		first := actionID(t, group[0])
		if first == "" {
			t.Fatalf("%s: no action for %+v", name, group[0])
		}
		for _, e := range group[1:] {
			if got := actionID(t, e); got != first {
				t.Errorf("%s: %s %s report named %q, want %q", name, e.Harness.CollectionMethod, e.Event.Action, got, first)
			}
		}
	}
	if actionID(t, hookPrompt) == actionID(t, pre) || actionID(t, pre) == actionID(t, otlpRequest) || actionID(t, otlpRequest) == actionID(t, otlpReply) {
		t.Fatal("actions of different kinds share an id")
	}
}

// A writer from before replies were named wrote each text block of a request as a reply of its own,
// all under the request's id and stamped with no reply. A reader keeps those blocks apart, and
// names a reply where its writer stamped one.
func TestLineActionNamesAReplyOnlyWhereItsWriterDid(t *testing.T) {
	block := withRequest(actionEvent("claude_code", CollectionMethodPoll, "agent.message", "s1"), "req_1", false)
	if got := LineAction(block); got != nil {
		t.Fatalf("an older writer's reply block = %+v, want none", got)
	}
	stamped := block
	StampAction(&stamped)
	if stamped.Action == nil || stamped.Action.Kind != ActionKindReply {
		t.Fatalf("a writer today stamps %+v, want a reply", stamped.Action)
	}
	if got := LineAction(stamped); got == nil || *got != *stamped.Action {
		t.Fatalf("a stamped reply = %+v, want %+v", got, stamped.Action)
	}
}

// The gateway and beacon-netd read gen_ai.response.id off the provider's reply: not the request id
// a runtime reports, and one an OpenAI-compatible provider can repeat across requests. Their usage
// lines name no request, so two requests that share a provider id never become one action; the tool
// call ids they see are the model's own and still name the call.
func TestActionOfNamesNoRequestFromTheWire(t *testing.T) {
	for _, method := range []string{CollectionMethodGateway, CollectionMethodProxy} {
		usage := withRequest(actionEvent("claude_code", method, "token.usage", "s1"), "msg_1", true)
		reply := withRequest(actionEvent("claude_code", method, "agent.message", "s1"), "msg_1", false)
		for _, e := range []Event{usage, reply} {
			if action := ActionOf(e); action != nil {
				t.Errorf("%s %s named %+v, want no action", method, e.Event.Action, action)
			}
		}
	}
	gatewayCall := withActionCall(actionEvent("claude_code", CollectionMethodGateway, "tool.invoked", "s1"), "toolu_1")
	hookCall := withActionCall(actionEvent("claude_code", CollectionMethodHook, "command.executed", "s1"), "toolu_1")
	if got, want := actionID(t, gatewayCall), actionID(t, hookCall); got == "" || got != want {
		t.Errorf("gateway call named %q, want the hook's %q", got, want)
	}
}

func TestActionOfKeepsDifferentActionsApart(t *testing.T) {
	call := withActionCall(actionEvent("claude_code", CollectionMethodHook, "command.executed", "s1"), "toolu_1")
	approval := withActionCall(actionEvent("claude_code", CollectionMethodOTLP, "approval.allowed", "s1"), "toolu_1")
	otherCall := withActionCall(actionEvent("claude_code", CollectionMethodHook, "command.executed", "s1"), "toolu_2")
	otherSession := withActionCall(actionEvent("claude_code", CollectionMethodHook, "command.executed", "s9"), "toolu_1")
	otherRuntime := withActionCall(actionEvent("codex_cli", CollectionMethodOTLP, "command.executed", "s1"), "toolu_1")
	ids := map[string]string{}
	for name, e := range map[string]Event{"call": call, "approval": approval, "other call": otherCall, "other session": otherSession, "other runtime": otherRuntime} {
		id := actionID(t, e)
		if id == "" {
			t.Fatalf("%s: no action", name)
		}
		if prior, ok := ids[id]; ok {
			t.Fatalf("%s and %s share action id %s", name, prior, id)
		}
		ids[id] = name
	}
	if kind := ActionOf(approval).Kind; kind != ActionKindApproval {
		t.Fatalf("approval kind = %q", kind)
	}
}

// What a runtime's identifiers do not prove, they do not name: the action is left to the report.
func TestActionOfTrustsOnlyWhatTheRuntimeContractSays(t *testing.T) {
	kimiPrompt := actionEvent("kimi_code", CollectionMethodHook, "prompt.submitted", "s1")
	kimiPrompt.Prompt = &PromptInfo{ID: "0"} // a per-agent turn counter, not a prompt id
	cursorHeadless := actionEvent("cursor", CollectionMethodHook, "prompt.submitted", "conv-1")
	cursorHeadless.Prompt = &PromptInfo{ID: "conv-1"} // generation_id repeating the conversation id
	cursorPrompt := actionEvent("cursor", CollectionMethodHook, "prompt.submitted", "conv-1")
	cursorPrompt.Prompt = &PromptInfo{ID: "gen-7"}
	qwenHookCall := withActionCall(actionEvent("qwen_code", CollectionMethodHook, "tool.invoked", "s1"), "toolu_1733_abc")
	qwenOTLPCall := withActionCall(actionEvent("qwen_code", CollectionMethodOTLP, "tool.invoked", "s1"), "call_1")
	claudeConstant := withActionCall(actionEvent("claude_code", CollectionMethodHook, "tool.invoked", "s1"), "toolu_plugin_check")
	sessionless := withActionCall(actionEvent("claude_code", CollectionMethodHook, "tool.invoked", ""), "toolu_1")
	unknown := withActionCall(actionEvent("some_new_agent", CollectionMethodHook, "tool.invoked", "s1"), "call_1")
	vscode := withActionCall(actionEvent("vscode_copilot", CollectionMethodHook, "tool.invoked", "s1"), "call_1")
	codexPrompt := actionEvent("codex_cli", CollectionMethodOTLP, "prompt.submitted", "s1")
	codexPrompt.Prompt = &PromptInfo{ID: "turn-1"}
	stopReply := actionEvent("claude_code", CollectionMethodHook, "agent.message", "s1") // no request id
	// Reasoning arrives in blocks no path joins, and OpenCode streams a reply in parts.
	reasoning := withRequest(actionEvent("claude_code", CollectionMethodPoll, "agent.reasoning", "s1"), "req_1", false)
	opencodeReply := withRequest(actionEvent("opencode", CollectionMethodPlugin, "agent.message", "s1"), "req_1", false)

	for name, e := range map[string]Event{
		"kimi turn number": kimiPrompt, "cursor headless generation": cursorHeadless,
		"claude constant call id": claudeConstant, "call without session": sessionless,
		"unknown runtime": unknown, "vscode call": vscode, "codex turn id": codexPrompt,
		"reply without request": stopReply, "reasoning of a request": reasoning, "reply of a runtime that streams parts": opencodeReply,
	} {
		if a := ActionOf(e); a != nil {
			t.Errorf("%s: named action %+v, want none", name, a)
		}
	}
	for name, e := range map[string]Event{"cursor prompt": cursorPrompt, "qwen otlp call": qwenOTLPCall, "qwen hook call": qwenHookCall} {
		if ActionOf(e) == nil {
			t.Errorf("%s: no action", name)
		}
	}
	if actionID(t, qwenHookCall) == actionID(t, qwenOTLPCall) {
		t.Fatal("qwen hook and OTLP call ids named one action")
	}
}

// Hooks an older install wrote under plain devin are Devin CLI's: their calls are the same actions
// the devin-cli hooks and the store name.
func TestLegacyDevinHooksNameDevinCLIActions(t *testing.T) {
	legacy := actionID(t, withActionCall(actionEvent("devin", CollectionMethodHook, "tool.invoked", "s1"), "read_12"))
	current := actionID(t, withActionCall(actionEvent("devin-cli", CollectionMethodPoll, "file.read", "s1"), "read_12"))
	if legacy == "" || legacy != current {
		t.Fatalf("legacy devin action %q, devin-cli %q, want one action", legacy, current)
	}
}

// The hook adapter builds events as maps; its reading must be ActionOf's, field for field.
func TestActionOfMapAgreesWithActionOf(t *testing.T) {
	prompt := actionEvent("claude_code", CollectionMethodHook, "prompt.submitted", "s1")
	prompt.Prompt = &PromptInfo{ID: "p-1", Text: "hi"}
	gateway := withActionCall(actionEvent("claude_code", CollectionMethodGateway, "file.read", "s1"), "toolu_9")
	gateway.Tool = &ToolInfo{Name: "Read", Argument: "paths[1]"}
	reply := withRequest(actionEvent("claude_code", CollectionMethodPoll, "agent.message", "s1"), "req_2", false)
	for _, e := range []Event{
		prompt, gateway, reply,
		withActionCall(actionEvent("qwen_code", CollectionMethodHook, "tool.invoked", "s1"), "toolu_x"),
		withRequest(actionEvent("claude_code", CollectionMethodOTLP, "session.activity", "s1"), "req_1", true),
		actionEvent("claude_code", CollectionMethodHook, "session.started", "s1"),
	} {
		data, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]interface{}
		if err := json.Unmarshal(data, &m); err != nil {
			t.Fatal(err)
		}
		typed, mapped := ActionOf(e), ActionOfMap(m)
		if (typed == nil) != (mapped == nil) || (typed != nil && *typed != *mapped) {
			t.Errorf("%s %s: ActionOf %+v, ActionOfMap %+v", e.Harness.CollectionMethod, e.Event.Action, typed, mapped)
		}
	}
}

// An action id is a contract like an event id: logs, shares and Cloud rows name actions by it, so
// a change to its derivation renames every action ever written. An event that records no account
// names its action as it did before actions were scoped by account.
func TestActionIDIsStableAcrossReleases(t *testing.T) {
	e := withActionCall(actionEvent("claude_code", CollectionMethodHook, "command.executed", "s1"), "toolu_1")
	for _, tc := range []struct {
		user UserInfo
		want string
	}{
		{UserInfo{}, "3dde31b3-56c7-5fbc-a4eb-96d05a4242b6"},
		{UserInfo{Name: "alice", UID: "501"}, "21d4cb3e-2f19-5e93-9d8a-940d2e010003"},
	} {
		e.User = tc.user
		if got := actionID(t, e); got != tc.want {
			t.Fatalf("action id under %+v = %s, want %s -- if this is deliberate, every action id Beacon has written just changed meaning", tc.user, got, tc.want)
		}
		if !uuidV5Pattern.MatchString(tc.want) {
			t.Fatal("action id is not a version 5 UUID")
		}
	}
}

// A report that must be cut to fit still says which action it is: the action block is among the
// minimal blocks every cut keeps.
func TestFitEventLineKeepsTheAction(t *testing.T) {
	e := withActionCall(actionEvent("claude_code", CollectionMethodHook, "command.executed", "s1"), "toolu_1")
	StampAction(&e)
	e.Command = &CommandInfo{Command: "cat big", Output: strings.Repeat("x", 3*DefaultMaxEventBytes)}
	e.Raw = map[string]interface{}{"payload": strings.Repeat("y", DefaultMaxEventBytes)}
	data, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	line, err := FitEventLine(data, 4096, nil)
	if err != nil {
		t.Fatal(err)
	}
	var cut Event
	if err := json.Unmarshal(line, &cut); err != nil {
		t.Fatal(err)
	}
	if cut.Action == nil || cut.Action.ID != e.Action.ID {
		t.Fatalf("cut line lost its action: %s", line)
	}
}

// A line cut to its minimal form keeps its writer's stamp but loses its prompt block, prompt id and
// all, with no mark on the id. A reader takes the stamp: the identifiers it was derived from are no
// longer on the line to name the action again.
func TestACutDownLineKeepsItsWritersAction(t *testing.T) {
	e := actionEvent("claude_code", CollectionMethodHook, "prompt.submitted", "s1")
	// A long message id outlasts the cut that drops the prompt's text, so only the minimal form fits.
	e.Prompt = &PromptInfo{ID: "p-1", MessageID: strings.Repeat("u", 400), Text: strings.Repeat("x", 3*DefaultMaxEventBytes)}
	StampAction(&e)
	if e.Action == nil {
		t.Fatal("the prompt names no action")
	}
	data, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	line, err := FitEventLine(data, 700, nil)
	if err != nil {
		t.Fatal(err)
	}
	var cut Event
	if err := json.Unmarshal(line, &cut); err != nil {
		t.Fatal(err)
	}
	if cut.Prompt != nil {
		t.Fatalf("the line was not cut to its minimal form: %s", line)
	}
	if got := LineAction(cut); got == nil || got.ID != e.Action.ID {
		t.Fatalf("a reader names the cut line %+v, want its writer's %+v", got, e.Action)
	}
}

// One account's reports of a call name one action whichever encoding wrote them -- the export's
// event and the hook adapter's map, each under the process's account -- and another account's
// report of the same session and call names another.
func TestActionOfScopesAnActionByItsAccount(t *testing.T) {
	exported := withActionCall(actionEvent("claude_code", CollectionMethodOTLP, "command.executed", "s1"), "toolu_1")
	hook := map[string]interface{}{
		"event":   map[string]interface{}{"action": "command.executed"},
		"harness": map[string]interface{}{"name": "claude_code", "collection_method": CollectionMethodHook},
		"user":    map[string]interface{}{"uid": ProcessUser().UID},
		"session": map[string]interface{}{"id": "s1"},
		"gen_ai":  map[string]interface{}{"tool": map[string]interface{}{"call": map[string]interface{}{"id": "toolu_1"}}},
	}
	own := ActionOf(exported)
	if own == nil || ProcessUser().UID == "" {
		t.Fatalf("action = %#v under account %+v, want a scoped tool_call", own, ProcessUser())
	}
	if got := ActionOfMap(hook); got == nil || got.ID != own.ID {
		t.Fatalf("the hook's report names %#v, want the export's %s", got, own.ID)
	}
	other := exported
	other.User = UserInfo{UID: ProcessUser().UID + "-other"}
	if got := ActionOf(other); got == nil || got.ID == own.ID {
		t.Fatalf("another account's report names %#v, want an action of its own", got)
	}
}

// A reader takes a line's stamped action where today's contract still names it, or where the line's
// identifiers were redacted or cut after its writer named it. A stamp today's contract does not make
// (a Copilot request id, which no two of Copilot's paths share) gives way, and an unstamped line
// whose call id was redacted names nothing: the redacted id would name every call it hides alike.
func TestLineActionTrustsOnlyWhatTodaysContractNames(t *testing.T) {
	call := withActionCall(actionEvent("claude_code", CollectionMethodHook, "tool.invoked", "s1"), "toolu_1")
	call.Tool = &ToolInfo{Name: "Bash"}
	call.Action = stampedAction(call)
	if got := LineAction(call); got == nil || *got != *call.Action {
		t.Fatalf("a stamp today's contract names = %+v, want it kept", got)
	}

	request := withRequest(actionEvent("copilot_cli", CollectionMethodOTLP, "token.usage", "s1"), "resp_1", true)
	request.Action = newAction(ActionKindModelRequest, "copilot_cli", "", "resp_1")
	if got := LineAction(request); got != nil {
		t.Fatalf("a request stamp Copilot's contract no longer names = %+v, want none", got)
	}

	damaged := withActionCall(actionEvent("claude_code", CollectionMethodHook, "tool.invoked", "s1"), "ghp_"+redactedValue)
	damaged.Tool = &ToolInfo{Name: "Bash"}
	if got := LineAction(damaged); got != nil {
		t.Fatalf("an unstamped line with a redacted call id = %+v, want none", got)
	}
	damaged.Action = call.Action
	if got := LineAction(damaged); got == nil || *got != *call.Action {
		t.Fatalf("the writer's stamp on a line whose call id was redacted = %+v, want it kept", got)
	}
}

// A fork copies its origin's calls, and a runtime that reuses call ids gives the copies the ids
// their originals had: Devin CLI's model numbers its reads read_12 in both sessions. A copy is
// marked without an id, since read_12 names both calls, and named as the call it copies: the
// fork's second read_12 is the origin's second.
func TestAReusedIDForkCopyJoinsTheCallItCopies(t *testing.T) {
	call := func(session, action string) Event {
		e := withActionCall(actionEvent("devin-cli", CollectionMethodHook, action, session), "read_12")
		e.Tool = &ToolInfo{Name: "read"}
		return e
	}
	grouper := NewActionGrouper()
	var original []string
	for range 2 {
		id, _ := grouper.Add(call("origin", "tool.invoked"))
		original = append(original, id)
		grouper.Add(call("origin", "tool.completed"))
	}
	for i := range 2 {
		copied := call("fork", "tool.invoked")
		StampReplay(&copied, "origin")
		if !copied.Action.ReplayMark() {
			t.Fatalf("copy %d action = %+v, want a mark without an id", i+1, copied.Action)
		}
		if err := copied.Validate(); err != nil {
			t.Fatalf("a marked copy does not validate: %v", err)
		}
		if id, _ := grouper.Add(copied); id != original[i] {
			t.Fatalf("copy %d named %q, want the origin's call %d, %q", i+1, id, i+1, original[i])
		}
		done := call("fork", "tool.completed")
		StampReplay(&done, "origin")
		grouper.Add(done)
	}
}

// A message the user queues into a running Claude Code turn keeps the turn's prompt id, and is a
// prompt of its own, named by its message id on every path that names one; the turn's first
// message is named by the prompt id alone, which every path -- the hook's too -- carries.
func TestAQueuedMessageIsAPromptOfItsOwn(t *testing.T) {
	prompt := func(method, messageID string) Event {
		e := actionEvent("claude_code", method, "prompt.submitted", "s1")
		e.Prompt = &PromptInfo{ID: "p-1", MessageID: messageID}
		return e
	}
	first := actionID(t, prompt(CollectionMethodHook, ""))
	queued := actionID(t, prompt(CollectionMethodOTLP, "u2"))
	if first == "" || queued == "" || first == queued {
		t.Fatalf("first %q, queued %q: want two prompts", first, queued)
	}
	if got := actionID(t, prompt(CollectionMethodOTLP, "")); got != first {
		t.Fatalf("the export's first message = %q, want the hook's %q", got, first)
	}
	if got := actionID(t, prompt(CollectionMethodPoll, "u2")); got != queued {
		t.Fatalf("the transcript's queued message = %q, want the export's %q", got, queued)
	}
	if got := ActionOfMap(map[string]interface{}{"event": map[string]interface{}{"action": "prompt.submitted"}, "harness": map[string]interface{}{"name": "claude_code"},
		"user": map[string]interface{}{"uid": ProcessUser().UID}, "session": map[string]interface{}{"id": "s1"}, "prompt": map[string]interface{}{"id": "p-1", "message_id": "u2"}}); got == nil || got.ID != queued {
		t.Fatalf("a map-held queued message = %+v, want %q", got, queued)
	}
}
