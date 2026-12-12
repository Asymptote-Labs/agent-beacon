package cmd

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/policycontract"
)

// Crush hook payloads live in testdata/crush: `source-derived/` is written from the v0.105.0
// source (see its README), `recorded/` holds payloads captured from a real session. Every test
// here reads payloads from those directories, so recorded payloads are a file drop.

var crushFixtureDirs = []string{
	filepath.Join("testdata", "crush", "recorded"),
	filepath.Join("testdata", "crush", "source-derived"),
}

type crushFixture struct {
	name string
	path string
	data []byte
}

// crushFixtures returns every payload, one per file name, preferring recorded/ over source-derived/.
func crushFixtures(t *testing.T) []crushFixture {
	t.Helper()
	seen := map[string]bool{}
	var out []crushFixture
	for _, dir := range crushFixtureDirs {
		paths, _ := filepath.Glob(filepath.Join(dir, "*.json"))
		sort.Strings(paths)
		for _, path := range paths {
			name := strings.TrimSuffix(filepath.Base(path), ".json")
			if seen[name] {
				continue
			}
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read %s: %v", path, err)
			}
			seen[name] = true
			out = append(out, crushFixture{name: name, path: path, data: data})
		}
	}
	if len(out) == 0 {
		t.Fatal("no Crush fixtures found")
	}
	return out
}

func crushFixtureBytes(t *testing.T, name string) []byte {
	t.Helper()
	for _, fixture := range crushFixtures(t) {
		if fixture.name == name {
			return fixture.data
		}
	}
	t.Fatalf("no Crush fixture named %s", name)
	return nil
}

func crushTestSetup(t *testing.T) string {
	t.Helper()
	setupHookConfigDirs(t)
	origPlatform := platformFlag
	t.Cleanup(func() { platformFlag = origPlatform })
	platformFlag = crushPlatform
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	t.Setenv("BEACON_ENDPOINT_MODE", "1")
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)
	t.Setenv("BEACON_DISABLE_GIT_METADATA", "1")
	for _, key := range []string{"CRUSH_EVENT", "CRUSH_SESSION_ID", "CRUSH_CWD"} {
		t.Setenv(key, "")
	}
	return logPath
}

// runCrushRaw runs the crush-event command in process with stdin as given, and returns what it
// wrote to stdout and stderr byte for byte, and the exit status it asked for (0 when it returned).
func runCrushRaw(t *testing.T, stdin []byte) (stdout, stderr string, code int) {
	t.Helper()
	stdinR, stdinW, _ := os.Pipe()
	stdoutR, stdoutW, _ := os.Pipe()
	stderrR, stderrW, _ := os.Pipe()
	origIn, origOut, origErr := os.Stdin, os.Stdout, os.Stderr
	os.Stdin, os.Stdout, os.Stderr = stdinR, stdoutW, stderrW
	go func() {
		_, _ = stdinW.Write(stdin)
		_ = stdinW.Close()
	}()
	outDone, errDone := make(chan string, 1), make(chan string, 1)
	go func() { b, _ := io.ReadAll(stdoutR); outDone <- string(b) }()
	go func() { b, _ := io.ReadAll(stderrR); errDone <- string(b) }()

	restoreExit := policyExit
	exits := []int{}
	policyExit = func(status int) { exits = append(exits, status) }
	runCrushEvent(nil, nil)
	policyExit = restoreExit

	_ = stdoutW.Close()
	_ = stderrW.Close()
	os.Stdin, os.Stdout, os.Stderr = origIn, origOut, origErr
	stdout, stderr = <-outDone, <-errDone
	_ = stdinR.Close()
	if len(exits) > 1 {
		t.Fatalf("exit requested %d times: %v", len(exits), exits)
	}
	if len(exits) == 1 {
		code = exits[0]
	}
	return stdout, stderr, code
}

func crushEventsWritten(t *testing.T, logPath string) []map[string]interface{} {
	t.Helper()
	return endpointEventsIfAny(t, logPath)
}

func crushOnly(t *testing.T, logPath, action string) map[string]interface{} {
	t.Helper()
	var found []map[string]interface{}
	for _, event := range crushEventsWritten(t, logPath) {
		if leaf(event, "event", "action") == action {
			found = append(found, event)
		}
	}
	if len(found) != 1 {
		t.Fatalf("want exactly one %s event, got %d in %v", action, len(found), crushActions(crushEventsWritten(t, logPath)))
	}
	return found[0]
}

func crushActions(events []map[string]interface{}) []string {
	out := []string{}
	for _, event := range events {
		out = append(out, leaf(event, "event", "action"))
	}
	return out
}

// ---------------------------------------------------------------------------
// Output contract, over every payload
// ---------------------------------------------------------------------------

// On Crush a JSON object on stdout pre-approves a tool or reaches the model, and any exit status
// but 0 is a deny (2), a turn halt (49) or an error. No payload may produce either.
func TestCrushEveryPayloadIsSilentAndExitsZero(t *testing.T) {
	for _, fixture := range crushFixtures(t) {
		t.Run(fixture.name, func(t *testing.T) {
			logPath := crushTestSetup(t)
			stdout, stderr, code := runCrushRaw(t, fixture.data)
			if stdout != "" {
				t.Fatalf("stdout = %q, want zero bytes", stdout)
			}
			if code != 0 {
				t.Fatalf("exit = %d, want 0 (stderr %q)", code, stderr)
			}
			var payload map[string]interface{}
			_ = json.Unmarshal(fixture.data, &payload)
			event := crushEventName(decodeCrushPayload(payload))
			if event == "" {
				t.Fatalf("fixture %s names no registered event", fixture.path)
			}
			requireCrushActions(t, fixture.name, crushActionsIn(t, logPath))
			events := crushEventsWritten(t, logPath)
			for _, written := range events {
				for _, check := range []struct{ got, want, name string }{
					{leaf(written, "harness", "name"), "crush", "harness.name"},
					{leaf(written, "harness", "collection_method"), "hook", "harness.collection_method"},
					{leaf(written, "event", "fidelity"), "observed", "event.fidelity"},
					{leaf(written, "session", "id"), getFirstStr(payload, "session_id"), "session.id"},
				} {
					if check.got != check.want {
						t.Errorf("%s = %q, want %q", check.name, check.got, check.want)
					}
				}
				if command, ok := written["command"].(map[string]interface{}); ok {
					if _, has := command["exit_code"]; has {
						t.Errorf("command.exit_code = %v; this payload reports none, so none may be written", command["exit_code"])
					}
				}
				// Approvals come only from PermissionResult; nothing else may claim a decision.
				action := leaf(written, "event", "action")
				if (action == "approval.allowed" || action == "approval.denied") && event != "PermissionResult" {
					t.Errorf("%s wrote %s; only PermissionResult carries a decision", event, action)
				}
			}
		})
	}
}

// Supported events and the installer contract: every name the adapter registers resolves.
func TestCrushEventNamesNormalizeLikeCrush(t *testing.T) {
	t.Setenv("CRUSH_EVENT", "")
	for in, want := range map[string]string{
		"PreToolUse":            "PreToolUse",
		"pretooluse":            "PreToolUse",
		"pre_tool_use":          "PreToolUse",
		"POST_TOOL_USE_FAILURE": "PostToolUseFailure",
		"permission_result":     "PermissionResult",
		"PreCompact":            "", // not registered: it can block compaction
		"SessionHeartbeat":      "",
	} {
		if got := crushEventName(crushPayload{HookEventName: in}); got != want {
			t.Errorf("crushEventName(%q) = %q, want %q", in, got, want)
		}
	}
	if got := len(registeredCrushEvents()); got != 12 {
		t.Errorf("registeredCrushEvents() has %d entries, want the 12 registered events", got)
	}
	t.Setenv("CRUSH_EVENT", "TurnEnd")
	if got := crushEventName(crushPayload{}); got != "TurnEnd" {
		t.Errorf("CRUSH_EVENT fallback = %q, want TurnEnd", got)
	}
}

// ---------------------------------------------------------------------------
// Policy seam
// ---------------------------------------------------------------------------

func TestCrushPolicyDenyExitsTwoWithReasonOnStderr(t *testing.T) {
	logPath := setupPolicyTest(t, crushPlatform, denyResponse)
	t.Setenv("BEACON_ENDPOINT_MODE", "1")
	stdout, stderr, code := runCrushRaw(t, crushFixtureBytes(t, "pre_tool_use_bash"))
	if code != crushBlockExitCode {
		t.Fatalf("exit = %d, want 2", code)
	}
	if !strings.Contains(stderr, "blocked by test") {
		t.Fatalf("stderr = %q, want the provider's reason", stderr)
	}
	if stdout != "" {
		t.Fatalf("stdout = %q, want zero bytes", stdout)
	}
	assertDenialEvent(t, logPath)
	for _, event := range crushEventsWritten(t, logPath) {
		if leaf(event, "event", "action") == "tool.invoked" {
			t.Fatal("a denied call was also recorded as invoked")
		}
	}
}

// PermissionRequest is observe-only on Crush; a provider deny there could not be enforced, so it
// must neither exit non-zero nor be recorded as enforced.
func TestCrushPermissionRequestNeverDenies(t *testing.T) {
	if denial := crushPolicyDenial("no", policycontract.PhasePermissionRequest); denial != nil {
		t.Fatalf("crushPolicyDenial(permission_request) = %#v, want nil", denial)
	}
	logPath := setupPolicyTest(t, crushPlatform, denyResponse)
	t.Setenv("BEACON_ENDPOINT_MODE", "1")
	stdout, _, code := runCrushRaw(t, crushFixtureBytes(t, "permission_request_bash"))
	if code != 0 || stdout != "" {
		t.Fatalf("exit = %d, stdout = %q; want 0 and nothing", code, stdout)
	}
	event := crushOnly(t, logPath, "approval.requested")
	if leaf(event, "approval", "decision") != "requested" {
		t.Fatalf("approval.decision = %q, want requested", leaf(event, "approval", "decision"))
	}
	if _, ok := event["policy"]; ok {
		t.Fatalf("permission request carries a policy block %v; nothing was enforced", event["policy"])
	}
}

// With a provider that allows, PreToolUse records the call and exits 0.
func TestCrushPolicyAllowRecordsTheCall(t *testing.T) {
	logPath := setupPolicyTest(t, crushPlatform, `{"decision":"allow"}`)
	t.Setenv("BEACON_ENDPOINT_MODE", "1")
	stdout, _, code := runCrushRaw(t, crushFixtureBytes(t, "pre_tool_use_bash"))
	if code != 0 || stdout != "" {
		t.Fatalf("exit = %d, stdout = %q; want 0 and nothing", code, stdout)
	}
	event := crushOnly(t, logPath, "tool.invoked")
	if got := leaf(event, "command", "command"); got != "echo ok" {
		t.Fatalf("command.command = %q", got)
	}
	if _, ok := event["approval"]; ok {
		t.Fatalf("pre-tool wrote an approval %v; nobody was asked", event["approval"])
	}
}

// ---------------------------------------------------------------------------
// Mapping
// ---------------------------------------------------------------------------

func TestCrushBashResultIsCommandExecutedWithoutExitCode(t *testing.T) {
	logPath := crushTestSetup(t)
	runCrushRaw(t, crushFixtureBytes(t, "post_tool_use_bash"))
	event := crushOnly(t, logPath, "command.executed")
	command, _ := event["command"].(map[string]interface{})
	if command["command"] != "go test ./..." {
		t.Fatalf("command.command = %v", command["command"])
	}
	if command["output"] != "ok  example.com/x 0.01s" {
		t.Fatalf("command.output = %v, want the tool_response", command["output"])
	}
	if _, ok := command["exit_code"]; ok {
		t.Fatalf("command.exit_code = %v; Crush sends none", command["exit_code"])
	}
	if got := callIDOfEvent(event); got != "call_1" {
		t.Fatalf("gen_ai.tool.call.id = %q, want tool_use_id", got)
	}
}

func TestCrushToolFailure(t *testing.T) {
	logPath := crushTestSetup(t)
	runCrushRaw(t, crushFixtureBytes(t, "post_tool_use_failure_bash"))
	event := crushOnly(t, logPath, "tool.failed")
	if leaf(event, "error", "type") != "tool_error" {
		t.Fatalf("error.type = %q", leaf(event, "error", "type"))
	}
	if callIDOfEvent(event) != "call_1" {
		t.Fatalf("gen_ai.tool.call.id = %q", callIDOfEvent(event))
	}
}

func TestCrushFileTools(t *testing.T) {
	for _, tc := range []struct {
		fixture, action, path, operation string
		wantDiff                         bool
	}{
		{"post_tool_use_view", "file.read", "/work/project/README.md", "read", false},
		{"post_tool_use_edit", "file.modified", "/work/project/README.md", "modify", true},
		{"post_tool_use_multiedit", "file.modified", "/repo/a.go", "modify", true},
		{"post_tool_use_write", "file.modified", "/work/project/notes.txt", "create", true},
	} {
		t.Run(tc.fixture, func(t *testing.T) {
			logPath := crushTestSetup(t)
			runCrushRaw(t, crushFixtureBytes(t, tc.fixture))
			event := crushOnly(t, logPath, tc.action)
			if got := leaf(event, "file", "path"); got != tc.path {
				t.Errorf("file.path = %q, want %q", got, tc.path)
			}
			if got := leaf(event, "file", "operation"); got != tc.operation {
				t.Errorf("file.operation = %q, want %q", got, tc.operation)
			}
			if diff := leaf(event, "file", "diff"); tc.wantDiff && diff == "" {
				t.Errorf("file.diff empty, want the change")
			}
		})
	}
}

func TestCrushOtherToolsAreToolCompleted(t *testing.T) {
	logPath := crushTestSetup(t)
	runCrushRaw(t, crushFixtureBytes(t, "post_tool_use_fetch"))
	event := crushOnly(t, logPath, "tool.completed")
	if leaf(event, "tool", "name") != "fetch" {
		t.Fatalf("tool.name = %q", leaf(event, "tool", "name"))
	}
	if _, ok := event["mcp"]; ok {
		t.Fatal("fetch recorded as MCP")
	}
}

func TestCrushMCPNames(t *testing.T) {
	for _, tc := range []struct{ fixture, action, server, tool string }{
		{"post_tool_use_mcp", "mcp.tool_invoked", "time", "get_current_time"},
		// A cleaned/shortened name carries a 6-hex digest segment, which is not part of the tool.
		{"post_tool_use_mcp_hashed", "mcp.tool_invoked", "my_server", "long_tool"},
		// Legacy single-underscore form: the split is ambiguous, so no server is claimed.
		{"post_tool_use_mcp_legacy", "mcp.tool_invoked", "", "my_server_do_thing"},
		{"pre_tool_use_mcp", "tool.invoked", "time", "get_current_time"},
	} {
		t.Run(tc.fixture, func(t *testing.T) {
			logPath := crushTestSetup(t)
			runCrushRaw(t, crushFixtureBytes(t, tc.fixture))
			event := crushOnly(t, logPath, tc.action)
			mcp, ok := event["mcp"].(map[string]interface{})
			if !ok {
				t.Fatalf("no mcp block in %v", event)
			}
			// An unclaimed server is absent from the typed event (empty fields are omitted).
			server, _ := mcp["server"].(string)
			if server != tc.server || mcp["tool"] != tc.tool {
				t.Fatalf("mcp server/tool = %v/%v, want %q/%q", mcp["server"], mcp["tool"], tc.server, tc.tool)
			}
		})
	}
	for _, name := range []string{"mcp__", "mcp__x", "mcp__a__b__nothex", "mcp_", "mcp_x", "bash"} {
		if _, _, ok := crushMCPName(name); ok {
			t.Errorf("crushMCPName(%q) accepted a name Crush's parser rejects", name)
		}
	}
}

func TestCrushPermissionResultDecisions(t *testing.T) {
	for _, tc := range []struct{ fixture, action, decision string }{
		{"permission_result_granted", "approval.allowed", "approve"},
		{"permission_result_denied", "approval.denied", "deny"},
		{"permission_result_cancelled", "approval.denied", "cancelled"},
	} {
		t.Run(tc.fixture, func(t *testing.T) {
			logPath := crushTestSetup(t)
			runCrushRaw(t, crushFixtureBytes(t, tc.fixture))
			event := crushOnly(t, logPath, tc.action)
			if got := leaf(event, "approval", "decision"); got != tc.decision {
				t.Fatalf("approval.decision = %q, want %q", got, tc.decision)
			}
			if leaf(event, "event", "fidelity") != "observed" {
				t.Fatal("a real operator decision must be observed")
			}
			if leaf(event, "tool", "name") == "" {
				t.Fatal("approval lost the tool it was about")
			}
		})
	}
}

func TestCrushTurnEndRecordsTheReply(t *testing.T) {
	logPath := crushTestSetup(t)
	runCrushRaw(t, crushFixtureBytes(t, "turn_end"))
	message := crushOnly(t, logPath, "agent.message")
	raw, _ := json.Marshal(message["gen_ai"])
	if !strings.Contains(string(raw), "All done: viewed, edited, wrote, ran commands.") {
		t.Fatalf("agent.message gen_ai = %s, want the last assistant message", raw)
	}
	end := crushOnly(t, logPath, "tool.completed")
	if leaf(end, "turn", "status") != "completed" {
		t.Fatalf("turn.status = %q", leaf(end, "turn", "status"))
	}
}

func TestCrushLifecycleEvents(t *testing.T) {
	for _, tc := range []struct{ fixture, action, status string }{
		{"session_start", "session.started", ""},
		{"session_end", "session.ended", ""},
		{"post_compact", "session.compacted", ""},
		{"stop_failure", "tool.completed", "error"},
		{"interrupt", "tool.completed", "aborted"},
	} {
		t.Run(tc.fixture, func(t *testing.T) {
			logPath := crushTestSetup(t)
			runCrushRaw(t, crushFixtureBytes(t, tc.fixture))
			event := crushOnly(t, logPath, tc.action)
			if got := leaf(event, "turn", "status"); got != tc.status {
				t.Fatalf("turn.status = %q, want %q", got, tc.status)
			}
		})
	}
	logPath := crushTestSetup(t)
	runCrushRaw(t, crushFixtureBytes(t, "turn_start"))
	if events := crushEventsWritten(t, logPath); len(events) != 0 {
		t.Fatalf("TurnStart wrote %v; it carries nothing to record", crushActions(events))
	}
}

// ---------------------------------------------------------------------------
// Hostile and malformed input
// ---------------------------------------------------------------------------

func TestCrushMalformedInputIsSilentAndExitsZero(t *testing.T) {
	for name, stdin := range map[string][]byte{
		"empty":            {},
		"whitespace":       []byte("  \n"),
		"not json":         []byte("hello world"),
		"truncated":        []byte(`{"hook_event_name":"PreToolUse","tool_inp`),
		"null":             []byte("null"),
		"array":            []byte(`[1,2,3]`),
		"string":           []byte(`"PreToolUse"`),
		"unknown event":    []byte(`{"hook_event_name":"FutureEvent","session_id":"s"}`),
		"no event":         []byte(`{"session_id":"s"}`),
		"missing fields":   []byte(`{"hook_event_name":"PostToolUse"}`),
		"wrong types":      []byte(`{"hook_event_name":"PostToolUse","session_id":7,"tool_name":["bash"],"tool_input":"x","tool_response":{"a":1}}`),
		"permission blank": []byte(`{"hook_event_name":"PermissionResult","session_id":"s","decision":"maybe"}`),
		"non-utf8":         append(append([]byte(`{"hook_event_name":"PostToolUse","session_id":"s","tool_name":"bash","tool_input":{"command":"echo `), 0xff, 0xfe), []byte(`"},"tool_response":"x"}`)...),
	} {
		t.Run(name, func(t *testing.T) {
			logPath := crushTestSetup(t)
			stdout, _, code := runCrushRaw(t, stdin)
			if stdout != "" || code != 0 {
				t.Fatalf("stdout = %q, exit = %d; want nothing and 0", stdout, code)
			}
			for _, event := range crushEventsWritten(t, logPath) {
				if leaf(event, "harness", "name") != "crush" {
					t.Fatalf("event %v not attributed to crush", event)
				}
			}
		})
	}
}

func TestCrushUnknownEventRecordsNothing(t *testing.T) {
	logPath := crushTestSetup(t)
	runCrushRaw(t, []byte(`{"hook_event_name":"FutureEvent","session_id":"s","tool_name":"bash","tool_input":{"command":"ls"}}`))
	if events := crushEventsWritten(t, logPath); len(events) != 0 {
		t.Fatalf("unknown event wrote %v", crushActions(events))
	}
}

func TestCrushNonUTF8IsRecordedAsValidJSON(t *testing.T) {
	logPath := crushTestSetup(t)
	stdin := append(append([]byte(`{"hook_event_name":"PostToolUse","session_id":"s","tool_name":"bash","tool_input":{"command":"echo `), 0xff), []byte(`"},"tool_response":"x"}`)...)
	runCrushRaw(t, stdin)
	event := crushOnly(t, logPath, "command.executed")
	if got := leaf(event, "command", "command"); !strings.HasPrefix(got, "echo ") {
		t.Fatalf("command.command = %q", got)
	}
}

func TestCrushEnvironmentFillsMissingSessionAndEvent(t *testing.T) {
	logPath := crushTestSetup(t)
	t.Setenv("CRUSH_EVENT", "SessionStart")
	t.Setenv("CRUSH_SESSION_ID", "env-sess")
	t.Setenv("CRUSH_CWD", "/env/cwd")
	runCrushRaw(t, []byte(`{}`))
	event := crushOnly(t, logPath, "session.started")
	if leaf(event, "session", "id") != "env-sess" || leaf(event, "session", "working_directory") != "/env/cwd" {
		t.Fatalf("session = %v", event["session"])
	}
}

// Recorded from Crush v0.105.0: denying a permission sends PermissionResult "denied" and then a
// PostToolUseFailure with error "User denied permission". The failure is a tool failure, not a
// second approval: only PermissionResult carries the decision.
func TestCrushDeniedPermissionFailureIsNotAnApproval(t *testing.T) {
	logPath := crushTestSetup(t)
	runCrushRaw(t, crushFixtureBytes(t, "post_tool_use_failure_denied"))
	event := crushOnly(t, logPath, "tool.failed")
	if _, ok := event["approval"]; ok {
		t.Fatalf("tool failure carries an approval %v", event["approval"])
	}
	if callIDOfEvent(event) != "call_2" {
		t.Fatalf("gen_ai.tool.call.id = %q", callIDOfEvent(event))
	}
}

// Recorded: a turn that ends on a denied tool has an empty last_assistant_message. Recording an
// empty agent.message would claim the agent said something.
func TestCrushTurnEndWithEmptyReplyWritesNoMessage(t *testing.T) {
	logPath := crushTestSetup(t)
	runCrushRaw(t, crushFixtureBytes(t, "turn_end_empty_reply"))
	for _, event := range crushEventsWritten(t, logPath) {
		if leaf(event, "event", "action") == "agent.message" {
			t.Fatalf("empty reply recorded as agent.message: %v", event)
		}
	}
	crushOnly(t, logPath, "tool.completed")
}

// Recorded: PermissionRequest's tool_input is the permission's own params (absolute file_path,
// old_content/new_content), not the model's tool input. The request must keep the tool and path.
func TestCrushPermissionRequestFromARealEdit(t *testing.T) {
	logPath := crushTestSetup(t)
	runCrushRaw(t, crushFixtureBytes(t, "permission_request_edit"))
	event := crushOnly(t, logPath, "approval.requested")
	if leaf(event, "tool", "name") != "edit" {
		t.Fatalf("tool.name = %q", leaf(event, "tool", "name"))
	}
	if got := leaf(event, "file", "path"); got != "/work/project/README.md" {
		t.Fatalf("file.path = %q", got)
	}
}

// Crush sends tool_response as a string (hooks/input.go, *string). A payload that breaks that
// contract loses only the response: json.Unmarshal skips the mistyped field and keeps the rest, so
// the session, tool and action are still recorded.
func TestCrushMistypedFieldKeepsTheRestOfThePayload(t *testing.T) {
	logPath := crushTestSetup(t)
	payload := `{"hook_event_name":"PostToolUse","session_id":"s-typed","cwd":"/work/project",` +
		`"tool_name":"view","tool_input":{"file_path":"README.md"},"tool_use_id":"call_9",` +
		`"tool_response":{"unexpected":"object"}}`
	stdout, _, code := runCrushRaw(t, []byte(payload))
	if code != 0 || stdout != "" {
		t.Fatalf("exit = %d, stdout = %q; want 0 and nothing", code, stdout)
	}
	event := crushOnly(t, logPath, "file.read")
	if got := leaf(event, "session", "id"); got != "s-typed" {
		t.Fatalf("session.id = %q, want s-typed", got)
	}
	if got := leaf(event, "file", "path"); got != "/work/project/README.md" {
		t.Fatalf("file.path = %q", got)
	}
}
