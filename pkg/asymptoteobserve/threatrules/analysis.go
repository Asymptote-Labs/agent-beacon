package threatrules

import (
	"maps"
	"slices"
	"strings"

	celast "github.com/google/cel-go/common/ast"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// MatchAnalysis is a match expression compiled on its own, outside any rule, and what the engine
// knows of it from compiling it: for a tool that shows an expression to its author before it is
// part of a policy, and evaluates it over a history (MatchSet).
type MatchAnalysis struct {
	// Fields are the event fields the expression reads, as CEL paths ("e.file.path"), sorted:
	// the longest selection from the event of each read, including the reads of the predicates it
	// calls, which are expanded where they are called.
	Fields []string
	// Actions are the event actions the expression can be true for, sorted (eventActions); nil
	// when it does not limit the action.
	Actions []string
	// Derived reports whether it reads an engine-derived field (DerivedFields).
	Derived bool
	// Cost is cel-go's static estimate of what one evaluation costs, in the units MaxEvalCost
	// limits, on an event of the size most events are within (typicalClass); nil when cel-go
	// cannot estimate it. A larger event can cost more, up to MaxEvalCost.
	Cost *CostEstimate

	match matcher
}

// CostEstimate is the least and the most an evaluation can cost.
type CostEstimate struct {
	Min, Max uint64
}

// typicalClass is the size class MatchAnalysis.Cost is estimated for: the smallest class widened
// (classTiers.widened), which most events are within: strings up to 1 KiB, 256 bytes inside
// lists, and lists up to 16 entries.
var typicalClass = classTiers{}.widened()

// MatchError is why a match expression does not compile, with where in it the first error is
// when cel-go knows: Line and Column are 1-based, and 0 when it does not.
type MatchError struct {
	Err          error
	Line, Column int
}

func (e *MatchError) Error() string { return e.Err.Error() }
func (e *MatchError) Unwrap() error { return e.Err }

// AnalyzeMatch compiles expr as CompileMatch does, against the library's definitions, and tells
// what the engine knows of it. Its error is a *MatchError. An expression that calls a predicate
// the library set aside for a newer spec fails with an *UnsupportedSpecError naming the spec, as
// a rule that calls one is set aside.
func (l *Library) AnalyzeMatch(expr string) (*MatchAnalysis, error) {
	if _, err := l.uses("", expr); err != nil {
		return nil, &MatchError{Err: err}
	}
	m, err := compileMatcher(l, expr)
	if err != nil {
		return nil, l.matchError(expr, err)
	}
	a := &MatchAnalysis{Fields: readFields(m.ast.NativeRep().Expr()), Derived: m.derived, match: m}
	if m.actions != nil {
		a.Actions = slices.Sorted(maps.Keys(m.actions))
	}
	if env, err := l.environment(); err == nil {
		if est, err := env.EstimateCost(m.ast, typicalClass.sizes()); err == nil {
			a.Cost = &CostEstimate{Min: est.Min, Max: est.Max}
		}
	}
	return a, nil
}

// matchError is the *MatchError of expr, which failed to compile with err: err with what is most
// likely wrong when it calls an unknown predicate (explain), positioned at the first issue cel-go
// reports. Compiling again to find it costs only an expression that failed.
func (l *Library) matchError(expr string, err error) *MatchError {
	out := &MatchError{Err: l.explain(expr, err)}
	env, envErr := l.environment()
	if envErr != nil {
		return out
	}
	_, iss := env.Compile(expr)
	if iss == nil || len(iss.Errors()) == 0 {
		return out
	}
	loc := iss.Errors()[0].Location
	if loc != nil && loc.Line() > 0 && loc.Column() >= 0 {
		out.Line, out.Column = loc.Line(), loc.Column()+1
	}
	return out
}

// readFields returns the event fields a checked expression reads, sorted: each selection chain
// from e, at its longest, so e.file.path counts once and not also as e.file.
func readFields(checked celast.Expr) []string {
	fields := map[string]bool{}
	inner := map[int64]bool{} // selections that are the operand of a longer one
	celast.PreOrderVisit(checked, celast.NewExprVisitor(func(e celast.Expr) {
		if e.Kind() != celast.SelectKind {
			return
		}
		path, ok := eventPath(e)
		if !ok {
			return
		}
		inner[e.AsSelect().Operand().ID()] = true
		if !inner[e.ID()] {
			fields[path] = true
		}
	}))
	return slices.Sorted(maps.Keys(fields))
}

// eventPath returns the CEL path of a selection chain that starts at the event variable.
func eventPath(e celast.Expr) (string, bool) {
	var names []string
	for e.Kind() == celast.SelectKind {
		names = append(names, e.AsSelect().FieldName())
		e = e.AsSelect().Operand()
	}
	if e.Kind() != celast.IdentKind || e.AsIdent() != eventVar {
		return "", false
	}
	slices.Reverse(names)
	return eventVar + "." + strings.Join(names, "."), true
}

// MatchSet is match expressions evaluated together on each event of a stream, as a scan
// evaluates a pack's: an event's derived fields are worked out once for every expression that
// reads them, and an expression an event's action rules out is not evaluated (it is false having
// evaluated nothing that could fail).
type MatchSet struct {
	x expressions
}

// NewMatchSet returns the set of the analyzed expressions, which it numbers in order.
func NewMatchSet(analyses []*MatchAnalysis) *MatchSet {
	match := make([]matcher, len(analyses))
	for i, a := range analyses {
		match[i] = a.match
	}
	return &MatchSet{x: newExpressions(match)}
}

// Eval evaluates on event each expression of the set that ask wants (every one when ask is nil)
// and gives answer each one that matched, or the error that stopped it, in which case it did not
// match. An expression that is false is not answered. A set is safe for concurrent use.
func (s *MatchSet) Eval(event asymptoteobserve.Event, ask func(i int) bool, answer func(i int, err error)) {
	s.x.evaluate(&eventInput{event: &event}, ask, func(i int, held bool, err error) bool {
		if err != nil || held {
			answer(i, err)
		}
		return true
	})
}
