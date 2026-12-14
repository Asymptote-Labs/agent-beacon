package policyexpr

import (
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
	lib, err := Library("")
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
	res := Check(nil, []Expr{{ID: "r", Expr: `e.event.action in ["prompt.submitted", "mcp.tool_invoked", "session.started"]`}})[0]
	if !slices.Equal(res.EventKinds, []string{"prompt", "tool_call"}) || len(res.Actions) != 3 {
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
	lib, err := Library(dir)
	if err != nil {
		t.Fatal(err)
	}
	results := Check(lib, []Expr{{ID: "own", Expr: "secret_path(e)"}, {ID: "baseline", Expr: "credential_file_read(e)"}})
	if !results[0].OK || results[1].OK {
		t.Fatalf("want the pack's predicate and not the baseline's: %+v", results)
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
		{ID: "any", Expr: `true`, EventKind: "any"},
		{ID: "bad", Expr: `e.fil.path == ""`},
		{ID: "kind", Expr: `true`, EventKind: "bogus"},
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
	if r := byID["any"]; r.Evaluated != 3 || !slices.Equal(r.Matched, []string{"env", "readme", "prompt"}) {
		t.Errorf("any: %+v", r)
	}
	for _, id := range []string{"bad", "kind"} {
		if r := byID[id]; r.Evaluated != 0 || r.ErrorCount != 1 || r.Errors[0].EventID != "" || len(r.Matched) != 0 {
			t.Errorf("%s: %+v", id, r)
		}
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
	exprs := []EvalExpr{{ID: "any", Expr: "true", EventKind: "any"}}
	if r := Eval(nil, exprs, stream, EvalOptions{LiveVisible: true})[0]; r.Evaluated != 1 || !slices.Equal(r.Matched, []string{"live-prompt"}) {
		t.Errorf("live visible: %+v", r)
	}
	if r := Eval(nil, exprs, stream, EvalOptions{})[0]; r.Evaluated != 3 {
		t.Errorf("all: %+v", r)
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
