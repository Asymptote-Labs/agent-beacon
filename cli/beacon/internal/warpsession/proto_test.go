package warpsession

import (
	"reflect"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
)

func at(sec int) time.Time { return fixtureBase.Add(time.Duration(sec) * time.Second) }

func messageByID(t *testing.T, task Task, id string) Message {
	t.Helper()
	for _, msg := range task.Messages {
		if msg.ID == id {
			return msg
		}
	}
	t.Fatalf("task %s has no message %s", task.ID, id)
	return Message{}
}

func TestDecodeTaskReadsWarpEncodedTask(t *testing.T) {
	root := decodeFixture(t, "root.pb")
	if root.ID != "task-root" || root.Description != "Fix the flaky test" || root.ParentTaskID != "" {
		t.Fatalf("task header = %q %q %q", root.ID, root.Description, root.ParentTaskID)
	}
	if len(root.Messages) != 27 {
		t.Fatalf("messages = %d, want 27", len(root.Messages))
	}

	query := messageByID(t, root, "m01")
	if query.Kind != KindUserQuery || query.Query != "Fix the flaky test in the payments package" || query.QueryPwd != "/home/dev/shop" {
		t.Fatalf("user query = %+v", query)
	}
	if query.TaskID != "task-root" || query.RequestID != "req-1" || !query.Time.Equal(at(0)) {
		t.Fatalf("message header = %q %q %v", query.TaskID, query.RequestID, query.Time)
	}
	if model := messageByID(t, root, "m02"); model.Kind != KindModelUsed || model.ModelID != "claude-4-sonnet" || model.ModelDisplayName != "Claude Sonnet 4" {
		t.Fatalf("model used = %+v", model)
	}
	if r := messageByID(t, root, "m03"); r.Kind != KindAgentReasoning || r.Text != "The test probably races on the clock." {
		t.Fatalf("reasoning = %+v", r)
	}
	if o := messageByID(t, root, "m04"); o.Kind != KindAgentOutput || o.Text != "Let me run the tests first." {
		t.Fatalf("output = %+v", o)
	}
	if s := messageByID(t, root, "m24"); s.Kind != KindSummarization || s.Text != "Fixed the flaky refund test." {
		t.Fatalf("summarization = %+v", s)
	}
}

func TestDecodeTaskReadsToolCalls(t *testing.T) {
	root := decodeFixture(t, "root.pb")
	tests := []struct {
		msg  string
		want ToolCall
	}{
		{"m05", ToolCall{ID: "tc-shell", Name: "run_shell_command", Command: "go test ./payments/...", Args: map[string]interface{}{"command": "go test ./payments/..."}}},
		{"m08", ToolCall{ID: "tc-read", Name: "read_files", Paths: []string{"payments/refund_test.go", "payments/refund.go"},
			Args: map[string]interface{}{"files": []interface{}{"payments/refund_test.go", "payments/refund.go"}}}},
		{"m12", ToolCall{ID: "tc-mcp", Name: "call_mcp_tool", MCPTool: "search_issues", MCPServer: "GitHub",
			Args: map[string]interface{}{"query": "flaky test", "limit": 3.0, "open": true}}},
		{"m16", ToolCall{ID: "tc-poll", Name: "read_shell_command_output", CommandID: "cmd-2"}},
		{"m18", ToolCall{ID: "tc-sub", Name: "subagent", SubagentTaskID: "task-child", Args: map[string]interface{}{"task_id": "task-child"}}},
		{"m22", ToolCall{ID: "tc-grep", Name: "grep", Paths: []string{"/home/dev/shop"},
			Args: map[string]interface{}{"path": "/home/dev/shop", "queries": []interface{}{"AWS_SECRET"}}}},
	}
	for _, tc := range tests {
		msg := messageByID(t, root, tc.msg)
		if msg.Kind != KindToolCall || msg.ToolCall == nil {
			t.Fatalf("%s kind = %v", tc.msg, msg.Kind)
		}
		if !reflect.DeepEqual(*msg.ToolCall, tc.want) {
			t.Errorf("%s call =\n %+v\nwant\n %+v", tc.msg, *msg.ToolCall, tc.want)
		}
	}
}

func TestDecodeTaskReadsFileEdits(t *testing.T) {
	call := messageByID(t, decodeFixture(t, "root.pb"), "m10").ToolCall
	want := []FileEdit{
		{Path: "payments/refund_test.go", Operation: "modify", Diff: "<<<<<<< SEARCH\ntime.Now()\n=======\nclock.Now()\n>>>>>>> REPLACE\n"},
		{Path: "payments/clock.go", Operation: "create", Diff: "package payments\n\nvar clock = realClock{}\n"},
		{Path: "payments/old_test.go", Operation: "delete"},
	}
	if call.Name != "apply_file_diffs" || !reflect.DeepEqual(call.Edits, want) {
		t.Fatalf("edits = %+v", call.Edits)
	}
	if !reflect.DeepEqual(call.Paths, []string{"payments/refund_test.go", "payments/clock.go", "payments/old_test.go"}) {
		t.Fatalf("paths = %v", call.Paths)
	}
}

func TestDecodeTaskReadsToolResults(t *testing.T) {
	root := decodeFixture(t, "root.pb")
	tests := []struct {
		msg  string
		want ToolResult
	}{
		{"m07", ToolResult{CallID: "tc-shell", Name: "run_shell_command", Command: "go test ./payments/...", Finished: true,
			Output: "--- FAIL: TestRefund\nFAIL", ExitCode: 1, CommandID: "cmd-1", Started: at(6), Ended: at(9)}},
		{"m09", ToolResult{CallID: "tc-read", Name: "read_files", Text: "package payments\npackage payments\n\nfunc Refund() {}\n",
			Files: []string{"payments/refund_test.go", "payments/refund.go"}}},
		{"m11", ToolResult{CallID: "tc-edit", Name: "apply_file_diffs"}},
		{"m13", ToolResult{CallID: "tc-mcp", Name: "call_mcp_tool", Text: "#42 TestRefund is flaky"}},
		{"m15", ToolResult{CallID: "tc-dev", Name: "run_shell_command", Command: "npm run dev", Output: "starting server", CommandID: "cmd-2", Running: true}},
		{"m17", ToolResult{CallID: "tc-poll", Name: "read_shell_command_output", Command: "npm run dev", Finished: true,
			Output: "starting server\nerror: port in use", ExitCode: 2, CommandID: "cmd-2", Started: at(18), Ended: at(39)}},
		{"m19", ToolResult{CallID: "tc-sub", Name: "subagent"}},
		{"m21", ToolResult{CallID: "tc-rm", Name: "cancel", Failure: "cancelled"}},
		{"m23", ToolResult{CallID: "tc-grep", Name: "denied_by_hook", Failure: "denied_by_hook", Reason: "blocked by policy"}},
	}
	for _, tc := range tests {
		msg := messageByID(t, root, tc.msg)
		if msg.Kind != KindToolCallResult || msg.ToolResult == nil {
			t.Fatalf("%s kind = %v", tc.msg, msg.Kind)
		}
		if !reflect.DeepEqual(*msg.ToolResult, tc.want) {
			t.Errorf("%s result =\n %+v\nwant\n %+v", tc.msg, *msg.ToolResult, tc.want)
		}
	}
}

func TestDecodeTaskReadsLegacyShellResultAndErrors(t *testing.T) {
	legacy := decodeFixture(t, "legacy.pb")
	got := *messageByID(t, legacy, "l03").ToolResult
	want := ToolResult{CallID: "tc-ls", Name: "run_shell_command", Command: "ls", Finished: true, Output: "README.md"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("legacy shell result = %+v", got)
	}
	if got := *messageByID(t, legacy, "l05").ToolResult; got.Failure != "error" || got.Reason != "server unavailable" {
		t.Fatalf("mcp error = %+v", got)
	}
	if call := messageByID(t, legacy, "l04").ToolCall; call.MCPServer != "srv-2" {
		t.Fatalf("an MCP server without a display name is named by its id, got %q", call.MCPServer)
	}
	if meta := messageByID(t, legacy, "l06").Metadata; meta == nil || meta.Outcome != 3 || meta.Incomplete || len(meta.Usage) != 0 {
		t.Fatalf("errored metadata = %+v", meta)
	}
}

func TestDecodeTaskReadsUsageAndReportedChargeOnly(t *testing.T) {
	root := decodeFixture(t, "root.pb")
	charged := messageByID(t, root, "m06").Metadata
	if charged == nil || charged.Incomplete || charged.Outcome != 1 || len(charged.Usage) != 1 {
		t.Fatalf("metadata = %+v", charged)
	}
	u := charged.Usage[0]
	// 1.5 + 0.75 + 0.25 + 0.5 cents, as Warp reported charging.
	if u.Model != "claude-4-sonnet" || u.Input != 1200 || u.Output != 300 || u.CacheRead != 800 || u.CacheWrite != 100 || !u.HasCost || u.CostCents != 3 {
		t.Fatalf("usage = %+v", u)
	}
	// m25 carries only Warp's list-price estimate, which is not a charge.
	estimated := messageByID(t, root, "m25").Metadata.Usage[0]
	if estimated.Model != "gpt-5" || estimated.Input != 500 || estimated.Output != 50 || estimated.HasCost || estimated.CostCents != 0 {
		t.Fatalf("estimated usage = %+v", estimated)
	}
}

func TestDecodeTaskReadsSubagentTask(t *testing.T) {
	child := decodeFixture(t, "child.pb")
	if child.ID != "task-child" || child.ParentTaskID != "task-root" || len(child.Messages) != 4 {
		t.Fatalf("child = %q parent %q, %d messages", child.ID, child.ParentTaskID, len(child.Messages))
	}
}

// A field or a oneof case a later Warp adds must be skipped, not fail the task.
func TestDecodeTaskSkipsFieldsItDoesNotKnow(t *testing.T) {
	blob := readFixture(t, "root.pb")
	want, err := DecodeTask(blob)
	if err != nil {
		t.Fatal(err)
	}
	extended := append([]byte(nil), blob...)
	extended = appendField(extended, 900, []byte("future task field"))
	extended = protowire.AppendTag(extended, 901, protowire.VarintType)
	extended = protowire.AppendVarint(extended, 7)
	extended = protowire.AppendTag(extended, 902, protowire.Fixed64Type)
	extended = protowire.AppendFixed64(extended, 7)
	got, err := DecodeTask(extended)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatal("unknown task fields changed the decoded task")
	}

	// A tool call of a case Beacon has no name for is still a call, named by its field number.
	var call []byte
	call = appendField(call, 1, []byte("tc-future"))
	call = appendField(call, 99, nil)
	var msg []byte
	msg = appendField(msg, msgID, []byte("m-future"))
	msg = appendField(msg, msgToolCall, call)
	msg = appendField(msg, 777, []byte("future message field"))
	task, err := DecodeTask(appendField(nil, taskMessages, msg))
	if err != nil {
		t.Fatal(err)
	}
	if len(task.Messages) != 1 || task.Messages[0].ToolCall == nil || task.Messages[0].ToolCall.Name != "tool_99" || task.Messages[0].ToolCall.ID != "tc-future" {
		t.Fatalf("future call = %+v", task.Messages)
	}
}

// A message of a case Beacon does not map is kept as KindOther and skipped by the mapper.
func TestDecodeTaskKeepsUnmappedMessagesAsOther(t *testing.T) {
	var msg []byte
	msg = appendField(msg, msgID, []byte("m-todo"))
	msg = appendField(msg, 17, []byte{}) // update_todos
	task, err := DecodeTask(appendField(nil, taskMessages, msg))
	if err != nil {
		t.Fatal(err)
	}
	if len(task.Messages) != 1 || task.Messages[0].Kind != KindOther {
		t.Fatalf("messages = %+v", task.Messages)
	}
}

func TestDecodeTaskRejectsMalformedBytes(t *testing.T) {
	blob := readFixture(t, "root.pb")
	if _, err := DecodeTask(blob[:len(blob)-3]); err == nil {
		t.Fatal("a truncated task decoded without error")
	}
	if _, err := DecodeTask([]byte{0xff, 0xff, 0xff}); err == nil {
		t.Fatal("garbage decoded without error")
	}
	// Every prefix decodes or fails cleanly; none may panic.
	for i := range blob {
		_, _ = DecodeTask(blob[:i])
	}
	if task, err := DecodeTask(nil); err != nil || len(task.Messages) != 0 {
		t.Fatalf("empty task = %+v, %v", task, err)
	}
}

// MCP arguments are a google.protobuf.Struct, which can nest without end; the decoder stops at a
// depth rather than recurse on whatever a database holds.
func TestDecodeStructStopsAtDepth(t *testing.T) {
	// Value{list_value: ListValue{values: [Value{...}]}} nested deeply.
	value := appendField(nil, 3, []byte("leaf")) // string_value
	for i := 0; i < 10000; i++ {
		list := appendField(nil, 1, value) // ListValue.values
		value = appendField(nil, 6, list)  // Value.list_value
	}
	var args []byte
	args = appendField(args, 1, appendField(appendField(nil, 1, []byte("deep")), 2, value)) // Struct.fields entry
	var mcp []byte
	mcp = appendField(mcp, 1, []byte("tool"))
	mcp = appendField(mcp, 2, args)
	var call []byte
	call = appendField(call, 1, []byte("tc"))
	call = appendField(call, 12, mcp)
	task, err := DecodeTask(appendField(nil, taskMessages, appendField(nil, msgToolCall, call)))
	if err != nil {
		t.Fatal(err)
	}
	if task.Messages[0].ToolCall.MCPTool != "tool" {
		t.Fatalf("call = %+v", task.Messages[0].ToolCall)
	}
}

func FuzzDecodeTask(f *testing.F) {
	for _, name := range []string{"root.pb", "child.pb", "legacy.pb"} {
		f.Add(readFixture(f, name))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		task, err := DecodeTask(b)
		if err != nil {
			return
		}
		// Whatever decodes must map without panicking, quiet or not.
		ref := SessionRef{ID: "fuzz", ModTimeUnixMS: fixtureBase.UnixMilli()}
		MapSession(SessionData{Ref: ref, Tasks: []Task{task}}, MapOptions{Now: fixtureBase})
		MapSession(SessionData{Ref: ref, Tasks: []Task{task}}, MapOptions{Now: fixtureBase.Add(time.Hour)})
	})
}
