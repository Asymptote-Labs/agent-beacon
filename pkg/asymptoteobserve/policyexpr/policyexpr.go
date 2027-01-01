// Package policyexpr checks and evaluates the CEL expressions of policy rules (beacon-mdr
// policy_rules) with the threat-rules engine, outside any rule pack: what `beacon rules check`
// and `beacon rules eval` print. An expression binds the event as e, as a rule's match does, and
// may call the predicates of the definitions it is checked with.
package policyexpr

import (
	"fmt"
	"io/fs"
	"iter"
	"os"
	"path/filepath"
	"slices"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/policyevent"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/rulestore"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/threatrules"
)

// Library returns the definitions expressions compile against: those of the pack under
// rulesDir, or, when it is "", those embedded with the baseline. Only a pack's definitions are
// read from rulesDir; its rules are not loaded.
//
// A definitions file that declares a spec newer than this engine's is set aside and returned in
// skipped, as a scan of the pack sets it aside: the rest of the pack still loads, and only an
// expression that calls one of its predicates fails, saying which spec it needs.
func Library(rulesDir string) (lib *threatrules.Library, skipped []threatrules.SkippedRule, err error) {
	if rulesDir == "" {
		lib, err := rulestore.BaselineDefinitions()
		return lib, nil, err
	}
	return definitionsOf(os.DirFS(rulesDir), rulesDir)
}

func definitionsOf(fsys fs.FS, root string) (*threatrules.Library, []threatrules.SkippedRule, error) {
	files, err := threatrules.ReadPackFS(fsys)
	if err != nil {
		return nil, nil, fmt.Errorf("read %s: %w", root, err)
	}
	var definitions []threatrules.DefinitionFile
	for _, f := range files {
		if f.Kind.Definitions() {
			definitions = append(definitions, threatrules.DefinitionFile{Name: f.Path, Data: f.Data})
		}
	}
	lib, skipped, err := threatrules.NewLibrary(definitions)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: definitions: %w", root, err)
	}
	for i := range skipped {
		skipped[i].Path = filepath.Join(root, skipped[i].Path)
	}
	return lib, skipped, nil
}

// Expr is one expression to check.
type Expr struct {
	ID   string `json:"id"`
	Expr string `json:"expr"`
}

// CheckResult is what checking an expression found: whether it compiles to a bool against the
// event schema and the definitions, and what the engine knows of it when it does.
type CheckResult struct {
	ID    string `json:"id"`
	OK    bool   `json:"ok"`
	Error *Error `json:"error"`
	// Fields are the event fields it reads ("e.file.path"), Actions the event actions it can be
	// true for when it limits them, and Derived whether it reads an engine-derived field.
	Fields  []string `json:"fields"`
	Actions []string `json:"actions"`
	// EventKinds are the policy event kinds ("prompt", "tool_call", "network", "session") of the actions
	// it is limited to (policyevent.KindOfAction), sorted; empty when it does not limit the action, or
	// limits it to actions of no kind.
	EventKinds []string `json:"event_kinds"`
	Derived    bool     `json:"derived"`
	// Cost is the engine's static estimate of one evaluation's cost (threatrules.MatchAnalysis).
	Cost *Cost `json:"cost"`
}

// Error is why an expression does not compile. Line and Column are 1-based, nil when the error
// has no position (an expression that types to something other than bool).
type Error struct {
	Message string `json:"message"`
	Line    *int   `json:"line"`
	Column  *int   `json:"column"`
}

// Cost is the least and the most one evaluation costs, in the units of threatrules.MaxEvalCost.
type Cost struct {
	Min uint64 `json:"min"`
	Max uint64 `json:"max"`
}

// Check checks each expression against lib, in order.
func Check(lib *threatrules.Library, exprs []Expr) []CheckResult {
	results := make([]CheckResult, len(exprs))
	for i, x := range exprs {
		results[i] = checkOne(lib, x)
	}
	return results
}

func checkOne(lib *threatrules.Library, x Expr) CheckResult {
	res := CheckResult{ID: x.ID, Fields: []string{}, Actions: []string{}, EventKinds: []string{}}
	a, err := lib.AnalyzeMatch(x.Expr)
	if err != nil {
		res.Error = errorOf(err)
		return res
	}
	res.OK, res.Derived = true, a.Derived
	if a.Fields != nil {
		res.Fields = a.Fields
	}
	if a.Actions != nil {
		res.Actions = a.Actions
		for _, action := range a.Actions {
			if kind := string(policyevent.KindOfAction(action)); kind != "" && !slices.Contains(res.EventKinds, kind) {
				res.EventKinds = append(res.EventKinds, kind)
			}
		}
		slices.Sort(res.EventKinds)
	}
	if a.Cost != nil {
		res.Cost = &Cost{Min: a.Cost.Min, Max: a.Cost.Max}
	}
	return res
}

func errorOf(err error) *Error {
	out := &Error{Message: err.Error()}
	if me, ok := err.(*threatrules.MatchError); ok && me.Line > 0 {
		line, column := me.Line, me.Column
		out.Line, out.Column = &line, &column
	}
	return out
}

// EvalExpr is one expression to evaluate, and the policy event_kind it applies to: "prompt",
// "tool_call", "network" or "session" (every event of the session; policyevent.Applies), or "" for
// every event.
type EvalExpr struct {
	ID        string `json:"id"`
	Expr      string `json:"expr"`
	EventKind string `json:"event_kind,omitempty"`
}

// Event is one event of a stream, and the id a result names it by.
type Event struct {
	ID    string
	Event asymptoteobserve.Event
}

// EvalOptions are what Eval keeps of the stream besides each expression's event_kind.
type EvalOptions struct {
	// LiveVisible evaluates what a live policy decides on: each prompt, tool call and session today's
	// enforcement hooks act on (policyevent.LiveVisible), once, however many records of it the
	// stream holds, and as the decision saw it (policyevent.DecisionView), before the call ran.
	LiveVisible bool
}

// MaxEvalErrors is how many of an expression's evaluation errors a result lists; ErrorCount
// counts them all.
const MaxEvalErrors = 100

// EvalResult is what evaluating an expression over a stream found. Evaluated counts the events
// it applied to; each of those matched (Matched), failed (Errors), or did not match. An
// evaluation error is never a match.
type EvalResult struct {
	ID        string      `json:"id"`
	Evaluated int         `json:"evaluated"`
	Matched   []string    `json:"matched"`
	Errors    []EvalError `json:"errors"`
	// ErrorCount counts every error, of which Errors lists the first MaxEvalErrors.
	ErrorCount int `json:"error_count"`
}

// EvalError is an expression's failure: on the event EventID, or, with EventID "", the
// expression's own (it does not compile, or its event_kind is unknown), in which case it is
// evaluated on no event.
type EvalError struct {
	EventID string `json:"event_id"`
	Message string `json:"message"`
}

// Eval evaluates each expression over events, in one pass: each event is read once, for every
// expression, and each expression compiled once, for every event.
func Eval(lib *threatrules.Library, exprs []EvalExpr, events iter.Seq[Event], opts EvalOptions) []EvalResult {
	results := make([]EvalResult, len(exprs))
	// compiled are the expressions that compile, numbered as the set numbers them, and at their
	// index into exprs.
	var compiled []*threatrules.MatchAnalysis
	var at []int
	for i, x := range exprs {
		results[i] = EvalResult{ID: x.ID, Matched: []string{}, Errors: []EvalError{}}
		if err := checkEventKind(x.EventKind); err != nil {
			results[i].fail("", err)
			continue
		}
		a, err := lib.AnalyzeMatch(x.Expr)
		if err != nil {
			results[i].fail("", err)
			continue
		}
		compiled = append(compiled, a)
		at = append(at, i)
	}
	if len(compiled) == 0 {
		return results
	}
	set := threatrules.NewMatchSet(compiled)
	applies := make([]bool, len(compiled))
	ask := func(j int) bool { return applies[j] }
	// decided are the actions (asymptoteobserve.LineAction) a live decision was already counted
	// for: a hook writes a call before it runs and again when it finishes, and one decision
	// covered both.
	decided := map[string]bool{}
	// Every event is read with the model its session's enforcement request names, before anything
	// is left out, so a session's start is seen even when only its prompts are evaluated.
	var models policyevent.SessionModels
	for ev := range events {
		ev.Event = models.Read(ev.Event)
		if opts.LiveVisible {
			if !policyevent.LiveVisible(ev.Event) {
				continue
			}
			if a := asymptoteobserve.LineAction(ev.Event); a.Valid() {
				if decided[a.ID] {
					continue
				}
				decided[a.ID] = true
			}
			view, ok := policyevent.DecisionView(ev.Event)
			if !ok {
				continue
			}
			ev.Event = view
		}
		wanted := false
		for j, i := range at {
			kind := exprs[i].EventKind
			// A session rule is checked after the fact and never decides live: what a live
			// policy decides on holds nothing for it.
			applies[j] = !(opts.LiveVisible && kind == string(policyevent.KindSession)) &&
				(kind == "" || policyevent.Applies(kind, ev.Event))
			if applies[j] {
				results[i].Evaluated++
				wanted = true
			}
		}
		if !wanted {
			continue
		}
		set.Eval(ev.Event, ask, func(j int, err error) {
			r := &results[at[j]]
			if err != nil {
				r.fail(ev.ID, err)
				return
			}
			r.Matched = append(r.Matched, ev.ID)
		})
	}
	return results
}

func (r *EvalResult) fail(eventID string, err error) {
	r.ErrorCount++
	if len(r.Errors) < MaxEvalErrors {
		r.Errors = append(r.Errors, EvalError{EventID: eventID, Message: err.Error()})
	}
}

func checkEventKind(kind string) error {
	if kind == "" || policyevent.ValidEventKind(kind) {
		return nil
	}
	return fmt.Errorf("event_kind %q: want %s, %s, %s or %s", kind, policyevent.KindPrompt, policyevent.KindToolCall, policyevent.KindNetwork, policyevent.KindSession)
}
