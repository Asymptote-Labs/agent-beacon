package cmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/policyexpr"
)

// setRulesExprOpts sets the flags of the expression commands for one test.
func setRulesExprOpts(t *testing.T, events string, liveVisible bool) {
	t.Helper()
	saved := rulesExprOpts
	t.Cleanup(func() { rulesExprOpts = saved })
	rulesExprOpts.json, rulesExprOpts.rulesDir, rulesExprOpts.events, rulesExprOpts.liveVisible = true, "", events, liveVisible
}

func TestRulesCheckJSON(t *testing.T) {
	setRulesExprOpts(t, "", false)
	var out bytes.Buffer
	in := `{"expressions":[{"id":"r1","expr":"credential_file_read(e)"},{"id":"r2","expr":"e.fil.path == \"x\""}]}`
	if err := runRulesCheck(strings.NewReader(in), &out, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	var results []policyexpr.CheckResult
	if err := json.Unmarshal(out.Bytes(), &results); err != nil {
		t.Fatalf("%v: %s", err, out.String())
	}
	if len(results) != 2 || !results[0].OK || results[1].OK || results[1].Error == nil || results[1].Error.Line == nil {
		t.Fatalf("results: %s", out.String())
	}
}

// Input that is not the request fails the command; an expression that does not compile does not.
func TestRulesCheckRejectsMalformedInput(t *testing.T) {
	setRulesExprOpts(t, "", false)
	for _, in := range []string{``, `not json`, `{"expressions":[`, `{}`, `{"expressions":[]} {}`, `{"expressions":"e"}`} {
		var out bytes.Buffer
		if err := runRulesCheck(strings.NewReader(in), &out, &bytes.Buffer{}); err == nil {
			t.Errorf("%q: want an error, got %s", in, out.String())
		}
	}
	var out bytes.Buffer
	if err := runRulesCheck(strings.NewReader(`{"expressions":[]}`), &out, &bytes.Buffer{}); err != nil || strings.TrimSpace(out.String()) != "[]" {
		t.Errorf("no expressions: %v %q", err, out.String())
	}
	rulesExprOpts.json = false
	if err := runRulesCheck(strings.NewReader(`{"expressions":[]}`), &out, &bytes.Buffer{}); err == nil {
		t.Error("want --json required")
	}
}

const rulesEvalEvents = `{"event":{"id":"ev-env","action":"file.read"},"file":{"path":"/r/.env"},"harness":{"name":"claude_code","collection_method":"hook"}}
{"event":{"action":"file.read"},"file":{"path":"/r/README"}}

not an event
{"event":{"action":"prompt.submitted"},"prompt":{"text":"hi"},"harness":{"name":"claude_code","collection_method":"hook"}}
`

func TestRulesEvalJSON(t *testing.T) {
	events := filepath.Join(t.TempDir(), "events.jsonl")
	if err := os.WriteFile(events, []byte(rulesEvalEvents), 0o644); err != nil {
		t.Fatal(err)
	}
	in := `{"expressions":[{"id":"read","expr":"e.event.action == \"file.read\"","event_kind":"tool_call"},{"id":"all","expr":"true"}]}`
	run := func(liveVisible bool) (map[string]policyexpr.EvalResult, string) {
		setRulesExprOpts(t, events, liveVisible)
		var out, errOut bytes.Buffer
		if err := runRulesEval(strings.NewReader(in), &out, &errOut); err != nil {
			t.Fatal(err)
		}
		var results []policyexpr.EvalResult
		if err := json.Unmarshal(out.Bytes(), &results); err != nil {
			t.Fatalf("%v: %s", err, out.String())
		}
		byID := map[string]policyexpr.EvalResult{}
		for _, r := range results {
			byID[r.ID] = r
		}
		return byID, errOut.String()
	}
	byID, warning := run(false)
	// An event without an id is named by its line, counted over every line of the file.
	if r := byID["read"]; r.Evaluated != 2 || !slices.Equal(r.Matched, []string{"ev-env", "line:2"}) {
		t.Errorf("read: %+v", r)
	}
	if r := byID["all"]; r.Evaluated != 3 || !slices.Equal(r.Matched, []string{"ev-env", "line:2", "line:5"}) {
		t.Errorf("all: %+v", r)
	}
	if !strings.Contains(warning, "1 line(s) skipped") {
		t.Errorf("warning = %q", warning)
	}
	// Today's tool hook sees only MCP calls; its prompt hook sees prompts.
	byID, _ = run(true)
	if r := byID["read"]; r.Evaluated != 0 {
		t.Errorf("live read: %+v", r)
	}
	if r := byID["all"]; !slices.Equal(r.Matched, []string{"line:5"}) {
		t.Errorf("live all: %+v", r)
	}
}

func TestRulesEvalFailsOnUnreadableInput(t *testing.T) {
	setRulesExprOpts(t, filepath.Join(t.TempDir(), "missing.jsonl"), false)
	var out, errOut bytes.Buffer
	if err := runRulesEval(strings.NewReader(`{"expressions":[{"id":"r","expr":"true"}]}`), &out, &errOut); err == nil {
		t.Error("want an error for a missing events file")
	}
	if err := runRulesEval(strings.NewReader(`{"expr":"true"}`), &out, &errOut); err == nil {
		t.Error("want an error for a request without expressions")
	}
	rulesExprOpts.events = ""
	if err := runRulesEval(strings.NewReader(`{"expressions":[]}`), &out, &errOut); err == nil {
		t.Error("want --events required")
	}
}

const rulesPackPredicates = `library: clitest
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

// --rules DIR means the same pack's definitions to check, eval and reference, laid out as the
// threat-rules.tar.gz release asset extracts: a rules/ folder with the definitions nested in it.
func TestRulesExprCommandsUseThePackUnderRules(t *testing.T) {
	root := t.TempDir()
	writeRuleFile(t, filepath.Join(root, "rules", "concepts"), "clitest.predicates.yaml", rulesPackPredicates)
	events := filepath.Join(root, "events.jsonl")
	if err := os.WriteFile(events, []byte(`{"event":{"id":"s","action":"file.read"},"file":{"path":"/x/secret"}}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	setRulesExprOpts(t, events, false)
	rulesExprOpts.rulesDir = root
	in := `{"expressions":[{"id":"own","expr":"secret_path(e)"},{"id":"baseline","expr":"credential_file_read(e)"}]}`

	var out bytes.Buffer
	if err := runRulesCheck(strings.NewReader(in), &out, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	var checked []policyexpr.CheckResult
	if err := json.Unmarshal(out.Bytes(), &checked); err != nil || !checked[0].OK || checked[1].OK {
		t.Fatalf("check: %v %s", err, out.String())
	}
	out.Reset()
	if err := runRulesEval(strings.NewReader(in), &out, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	var evaluated []policyexpr.EvalResult
	if err := json.Unmarshal(out.Bytes(), &evaluated); err != nil || !slices.Equal(evaluated[0].Matched, []string{"s"}) || evaluated[1].ErrorCount != 1 {
		t.Fatalf("eval: %v %s", err, out.String())
	}
	out.Reset()
	if err := runRulesReference(&out, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	var ref struct {
		Predicates []referencePredicate `json:"predicates"`
	}
	if err := json.Unmarshal(out.Bytes(), &ref); err != nil || len(ref.Predicates) != 1 || ref.Predicates[0].Signature != "secret_path(e)" {
		t.Fatalf("reference: %v %s", err, out.String())
	}
}

func TestRulesReferenceJSON(t *testing.T) {
	setRulesExprOpts(t, "", false)
	var out bytes.Buffer
	if err := runRulesReference(&out, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	var ref struct {
		Fields     []referenceField     `json:"fields"`
		Predicates []referencePredicate `json:"predicates"`
	}
	if err := json.Unmarshal(out.Bytes(), &ref); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"e.file.path": "string", "e.command.parsed_commands[].name": "string"}
	for _, f := range ref.Fields {
		if typ, ok := want[f.Path]; ok && typ == f.Type {
			delete(want, f.Path)
		}
	}
	if len(want) > 0 {
		t.Errorf("missing fields %v", want)
	}
	if !slices.ContainsFunc(ref.Predicates, func(p referencePredicate) bool { return p.Signature == "credential_file_read(e)" }) {
		t.Errorf("credential_file_read(e) not listed among %d predicates", len(ref.Predicates))
	}
}
