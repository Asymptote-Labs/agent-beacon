package policyexpr

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/threatrules"
)

func baseline(t *testing.T) *threatrules.Library {
	t.Helper()
	lib, _, err := Library("")
	if err != nil {
		t.Fatal(err)
	}
	return lib
}

func TestCheckReportsFieldsActionsAndDerived(t *testing.T) {
	results := Check(nil, []Expr{
		{ID: "read", Expr: `e.event.action in ["file.read", "file.modified"] && e.file.path.endsWith(".env") && has(e.file.path)`},
		{ID: "rm", Expr: `e.command.parsed_commands.exists(c, c.name == "rm")`},
	})
	read, rm := results[0], results[1]
	if !read.OK || read.Error != nil || read.ID != "read" {
		t.Fatalf("read: %+v", read)
	}
	if !slices.Equal(read.Fields, []string{"e.event.action", "e.file.path"}) {
		t.Errorf("read fields = %v, want each chain once at its longest", read.Fields)
	}
	if !slices.Equal(read.Actions, []string{"file.modified", "file.read"}) || read.Derived {
		t.Errorf("read actions = %v derived = %v", read.Actions, read.Derived)
	}
	if !slices.Equal(read.EventKinds, []string{"tool_call"}) {
		t.Errorf("read event_kinds = %v", read.EventKinds)
	}
	if read.Cost == nil || read.Cost.Max < read.Cost.Min {
		t.Errorf("read cost = %+v", read.Cost)
	}
	if !rm.OK || !rm.Derived || len(rm.Actions) != 0 || len(rm.EventKinds) != 0 || !slices.Equal(rm.Fields, []string{"e.command.parsed_commands"}) {
		t.Errorf("rm: %+v", rm)
	}
}

// The event kinds are those of the pinned actions; an action of neither kind adds none.
func TestCheckEventKindsOfPinnedActions(t *testing.T) {
	res := Check(nil, []Expr{{ID: "r", Expr: `e.event.action in ["prompt.submitted", "mcp.tool_invoked", "session.started", "session.ended"]`}})[0]
	if !slices.Equal(res.EventKinds, []string{"prompt", "session", "tool_call"}) || len(res.Actions) != 4 {
		t.Errorf("event_kinds = %v actions = %v", res.EventKinds, res.Actions)
	}
}

func TestCheckUnknownFieldHasPosition(t *testing.T) {
	res := Check(nil, []Expr{{ID: "r1", Expr: "e.event.action == \"file.read\" &&\n  e.fil.path == \"x\""}})[0]
	if res.OK || res.Error == nil {
		t.Fatalf("want a failure: %+v", res)
	}
	if !strings.Contains(res.Error.Message, "undefined field 'fil'") {
		t.Errorf("message = %q", res.Error.Message)
	}
	if res.Error.Line == nil || res.Error.Column == nil || *res.Error.Line != 2 || *res.Error.Column != 4 {
		t.Errorf("position = %v:%v, want 2:4", res.Error.Line, res.Error.Column)
	}
	if res.Fields == nil || res.Actions == nil || res.Cost != nil {
		t.Errorf("a failure has empty lists and no cost: %+v", res)
	}
}

func TestCheckNonBoolHasNoPosition(t *testing.T) {
	res := Check(nil, []Expr{{ID: "r1", Expr: "e.file.path"}})[0]
	if res.OK || res.Error == nil || !strings.Contains(res.Error.Message, "bool") {
		t.Fatalf("want a non-bool failure: %+v", res)
	}
	if res.Error.Line != nil || res.Error.Column != nil {
		t.Errorf("position = %v:%v, want none", res.Error.Line, res.Error.Column)
	}
}

// A policy rule calls the predicates built in with the baseline without naming a pack, and they
// are expanded: what they read counts as read.
func TestCheckBaselinePredicateCompiles(t *testing.T) {
	expr := []Expr{{ID: "cred", Expr: "credential_file_read(e)"}}
	res := Check(baseline(t), expr)[0]
	if !res.OK {
		t.Fatalf("credential_file_read(e) with the baseline: %+v", res.Error)
	}
	if !slices.Contains(res.Fields, "e.file.path") {
		t.Errorf("fields = %v, want the predicate's reads", res.Fields)
	}
	if res := Check(nil, expr)[0]; res.OK || !strings.Contains(res.Error.Message, "not a predicate") {
		t.Errorf("without definitions: %+v", res)
	}
}

const packPredicates = `library: policytest
version: 1
definitions:
  - name: secret_path
    params: [e]
    description: The event reads a file named secret.
    body: e.file.path.endsWith("/secret")
    tests:
      - name: hit
        verdict: match
        events:
          - event: { action: file.read }
            file: { path: /x/secret }
`

func TestLibraryFromRulesDirReplacesBaseline(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "policytest.predicates.yaml"), []byte(packPredicates), 0o644); err != nil {
		t.Fatal(err)
	}
	// A rule of the pack that does not load does not matter: only definitions are read.
	if err := os.WriteFile(filepath.Join(dir, "broken.rule.yaml"), []byte("id: [\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	lib, skipped, err := Library(dir)
	if err != nil || len(skipped) != 0 {
		t.Fatal(err, skipped)
	}
	results := Check(lib, []Expr{{ID: "own", Expr: "secret_path(e)"}, {ID: "baseline", Expr: "credential_file_read(e)"}})
	if !results[0].OK || results[1].OK {
		t.Fatalf("want the pack's predicate and not the baseline's: %+v", results)
	}
}

// A definitions file for a newer spec is set aside, as a scan sets it aside: the rest of the pack
// loads, and only an expression that calls its predicates fails, naming the spec it needs.
func TestLibraryFromRulesDirSetsAsideNewerDefinitions(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "policytest.predicates.yaml"), []byte(packPredicates), 0o644); err != nil {
		t.Fatal(err)
	}
	newer := strings.Replace(strings.Replace(packPredicates, "library: policytest", "spec: threat-rules/v99.0\nlibrary: future", 1), "secret_path", "future_path", -1)
	if err := os.WriteFile(filepath.Join(dir, "future.predicates.yaml"), []byte(newer), 0o644); err != nil {
		t.Fatal(err)
	}
	lib, skipped, err := Library(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(skipped) != 1 || !strings.HasPrefix(skipped[0].Path, dir) {
		t.Fatalf("skipped = %+v, want the newer file under %s", skipped, dir)
	}
	results := Check(lib, []Expr{{ID: "own", Expr: "secret_path(e)"}, {ID: "future", Expr: "future_path(e)"}})
	if !results[0].OK {
		t.Errorf("the rest of the pack: %+v", results[0].Error)
	}
	if results[1].OK || !strings.Contains(results[1].Error.Message, "threat-rules/v99.0") {
		t.Errorf("calling a set-aside predicate: %+v", results[1].Error)
	}
}

func events(es ...Event) func(func(Event) bool) {
	return func(yield func(Event) bool) {
		for _, e := range es {
			if !yield(e) {
				return
			}
		}
	}
}

func ev(id, action string, edit func(*asymptoteobserve.Event)) Event {
	e := asymptoteobserve.Event{Event: asymptoteobserve.EventInfo{ID: id, Action: action}}
	if edit != nil {
		edit(&e)
	}
	return Event{ID: id, Event: e}
}

func TestEvalThreeWayAndEventKind(t *testing.T) {
	stream := events(
		ev("env", "file.read", func(e *asymptoteobserve.Event) { e.File = &asymptoteobserve.FileInfo{Path: "/r/.env"} }),
		ev("readme", "file.read", func(e *asymptoteobserve.Event) { e.File = &asymptoteobserve.FileInfo{Path: "/r/README"} }),
		ev("prompt", "prompt.submitted", nil),
		ev("other", "session.started", nil),
	)
	results := Eval(nil, []EvalExpr{
		{ID: "env", Expr: `e.file.path.endsWith(".env")`, EventKind: "tool_call"},
		// Fails on every event with a path that is not a number: an error is not a match, even
		// where the rest of the expression holds.
		{ID: "conv", Expr: `int(e.file.path) > 0 && e.event.action == "file.read"`, EventKind: "tool_call"},
		{ID: "all", Expr: `e.event.action != ""`},
		// A session rule looks at the whole session: every event of it.
		{ID: "session", Expr: `e.event.action != "prompt.submitted"`, EventKind: "session"},
		{ID: "bad", Expr: `e.fil.path == ""`},
		{ID: "kind", Expr: `true`, EventKind: "bogus"},
		{ID: "any", Expr: `true`, EventKind: "any"},
	}, stream, EvalOptions{})
	byID := map[string]EvalResult{}
	for _, r := range results {
		byID[r.ID] = r
	}
	if r := byID["env"]; r.Evaluated != 2 || !slices.Equal(r.Matched, []string{"env"}) || r.ErrorCount != 0 {
		t.Errorf("env: %+v", r)
	}
	if r := byID["conv"]; r.Evaluated != 2 || len(r.Matched) != 0 || r.ErrorCount != 2 || r.Errors[0].EventID != "env" {
		t.Errorf("conv: %+v", r)
	}
	if r := byID["all"]; r.Evaluated != 4 || len(r.Matched) != 4 {
		t.Errorf("all (no event_kind evaluates every event): %+v", r)
	}
	if r := byID["session"]; r.Evaluated != 4 || !slices.Equal(r.Matched, []string{"env", "readme", "other"}) {
		t.Errorf("session: %+v", r)
	}
	for _, id := range []string{"bad", "kind", "any"} {
		if r := byID[id]; r.Evaluated != 0 || r.ErrorCount != 1 || r.Errors[0].EventID != "" || len(r.Matched) != 0 {
			t.Errorf("%s: %+v", id, r)
		}
	}
}

// testdata/network.json says what rules on connections mean, for every evaluator of them.
func TestNetworkVectors(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "network.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Events []struct {
			ID    string                 `json:"id"`
			Event asymptoteobserve.Event `json:"event"`
		} `json:"events"`
		Expressions []struct {
			ID, Expr   string
			Matched    []string
			Fields     []string
			EventKinds []string `json:"event_kinds"`
		} `json:"expressions"`
	}
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	var stream []Event
	connections := 0
	for _, e := range v.Events {
		stream = append(stream, Event{ID: e.ID, Event: e.Event})
		if e.Event.Event.Action == asymptoteobserve.ActionNetworkConnection {
			connections++
		}
	}
	for _, x := range v.Expressions {
		t.Run(x.ID, func(t *testing.T) {
			check := Check(nil, []Expr{{ID: x.ID, Expr: x.Expr}})[0]
			if !check.OK || !slices.Equal(check.Fields, x.Fields) || !slices.Equal(check.EventKinds, x.EventKinds) {
				t.Errorf("check: %+v (%+v)", check, check.Error)
			}
			rule := []EvalExpr{{ID: x.ID, Expr: x.Expr, EventKind: "network"}}
			r := Eval(nil, rule, slices.Values(stream), EvalOptions{})[0]
			if r.Evaluated != connections || r.ErrorCount != 0 || !slices.Equal(r.Matched, x.Matched) {
				t.Errorf("eval: %+v", r)
			}
			// No hook decides on a connection.
			if r := Eval(nil, rule, slices.Values(stream), EvalOptions{LiveVisible: true})[0]; r.Evaluated != 0 || r.ErrorCount != 0 {
				t.Errorf("live visible: %+v", r)
			}
		})
	}
}

func TestEvalLiveVisible(t *testing.T) {
	hook := func(e *asymptoteobserve.Event) {
		e.Harness = asymptoteobserve.HarnessInfo{Name: asymptoteobserve.HarnessClaudeCode, CollectionMethod: asymptoteobserve.CollectionMethodHook}
	}
	stream := events(
		ev("live-prompt", "prompt.submitted", hook),
		ev("export-prompt", "prompt.submitted", nil),
		// Today's tool hook sees only MCP calls.
		ev("hook-read", "file.read", hook),
	)
	exprs := []EvalExpr{{ID: "all", Expr: "true"}, {ID: "session", Expr: "true", EventKind: "session"}}
	live := Eval(nil, exprs, stream, EvalOptions{LiveVisible: true})
	if r := live[0]; r.Evaluated != 1 || !slices.Equal(r.Matched, []string{"live-prompt"}) {
		t.Errorf("live visible: %+v", r)
	}
	// A session rule is checked after the fact: nothing it matches was a live decision.
	if r := live[1]; r.Evaluated != 0 || len(r.Matched) != 0 || r.ErrorCount != 0 {
		t.Errorf("live visible session rule: %+v", r)
	}
	for _, r := range Eval(nil, exprs, stream, EvalOptions{}) {
		if r.Evaluated != 3 {
			t.Errorf("%s: %+v", r.ID, r)
		}
	}
}

// A prompt or tool call is evaluated with its session's model in force, the model the enforcement
// request for it names: Claude Code names the model only at SessionStart.
func TestEvalReadsEachEventWithItsSessionsModel(t *testing.T) {
	inSession := func(id, model string) func(*asymptoteobserve.Event) {
		return func(e *asymptoteobserve.Event) {
			e.Harness = asymptoteobserve.HarnessInfo{Name: asymptoteobserve.HarnessClaudeCode, CollectionMethod: asymptoteobserve.CollectionMethodHook}
			e.Session, e.Model = &asymptoteobserve.SessionInfo{ID: id}, model
		}
	}
	stream := events(
		ev("start", "session.started", inSession("s1", "o1")),
		ev("prompt", "prompt.submitted", inSession("s1", "")),
		ev("other", "prompt.submitted", inSession("s2", "")),
	)
	exprs := []EvalExpr{{ID: "model", Expr: `e.model == "o1"`, EventKind: "prompt"}}
	for _, opts := range []EvalOptions{{}, {LiveVisible: true}} {
		if r := Eval(nil, exprs, stream, opts)[0]; r.Evaluated != 2 || !slices.Equal(r.Matched, []string{"prompt"}) {
			t.Errorf("live visible %v: %+v", opts.LiveVisible, r)
		}
	}
}

// A hook writes an MCP call before it runs and again, with its result, when it finishes; one live
// decision covered both, before the call ran.
func TestEvalLiveVisibleDecidesEachCallOnce(t *testing.T) {
	call := func(e *asymptoteobserve.Event) {
		e.Harness = asymptoteobserve.HarnessInfo{Name: asymptoteobserve.HarnessClaudeCode, CollectionMethod: asymptoteobserve.CollectionMethodHook}
		e.Session = &asymptoteobserve.SessionInfo{ID: "s1"}
		e.Tool = &asymptoteobserve.ToolInfo{Name: "mcp__db__query"}
		e.MCP = &asymptoteobserve.MCPInfo{Server: "db", Tool: "query"}
		e.GenAI = &asymptoteobserve.GenAIInfo{Tool: &asymptoteobserve.GenAIToolInfo{Name: "query", Call: &asymptoteobserve.GenAIToolCallInfo{
			ID: "toolu_1", Arguments: map[string]interface{}{"sql": "select 1"},
		}}}
	}
	before := ev("before", "tool.invoked", call)
	after := ev("after", "mcp.tool_invoked", func(e *asymptoteobserve.Event) {
		call(e)
		e.GenAI.Tool.Call.Result = map[string]interface{}{"rows": 1}
		e.GenAI.Tool.Call.ResultText = `{"rows":1}`
	})
	if a, b := asymptoteobserve.LineAction(before.Event), asymptoteobserve.LineAction(after.Event); !a.Valid() || !b.Valid() || a.ID != b.ID {
		t.Fatalf("the two records name one action: %+v %+v", a, b)
	}
	exprs := []EvalExpr{
		{ID: "server", Expr: `e.mcp.server == "db"`, EventKind: "tool_call"},
		{ID: "action", Expr: `e.event.action == "mcp.tool_invoked"`, EventKind: "tool_call"},
		{ID: "result", Expr: `e.gen_ai.tool.call.result_text != ""`, EventKind: "tool_call"},
	}
	results := Eval(nil, exprs, events(before, after), EvalOptions{LiveVisible: true})
	if r := results[0]; r.Evaluated != 1 || !slices.Equal(r.Matched, []string{"before"}) {
		t.Errorf("server: %+v", r)
	}
	if r := results[1]; !slices.Equal(r.Matched, []string{"before"}) {
		t.Errorf("action (the decision's, whichever record): %+v", r)
	}
	if r := results[2]; len(r.Matched) != 0 || r.ErrorCount != 0 {
		t.Errorf("result (never seen before the call ran): %+v", r)
	}
	// Without --live-visible every record is evaluated as written.
	if r := Eval(nil, exprs[:1], events(before, after), EvalOptions{})[0]; r.Evaluated != 2 {
		t.Errorf("all records: %+v", r)
	}
}

func TestEvalCapsListedErrors(t *testing.T) {
	es := make([]Event, MaxEvalErrors+5)
	for i := range es {
		es[i] = ev("", "file.read", func(e *asymptoteobserve.Event) { e.File = &asymptoteobserve.FileInfo{Path: "x"} })
	}
	r := Eval(nil, []EvalExpr{{ID: "conv", Expr: "int(e.file.path) > 0"}}, events(es...), EvalOptions{})[0]
	if len(r.Errors) != MaxEvalErrors || r.ErrorCount != len(es) || r.Evaluated != len(es) {
		t.Errorf("errors listed %d, counted %d, evaluated %d", len(r.Errors), r.ErrorCount, r.Evaluated)
	}
}
