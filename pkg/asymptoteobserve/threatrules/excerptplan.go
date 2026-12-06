package threatrules

import (
	"fmt"
	"regexp"
	"regexp/syntax"
	"slices"

	celast "github.com/google/cel-go/common/ast"
	"github.com/google/cel-go/common/operators"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/textscan"
)

// A writer keeps only the first few kilobytes of a prompt, a tool description, a tool result and
// a command's output, and keeps beside them excerpts of what it cut that a rule would match on
// (textscan.Finder). It learns what the rules ask of those fields from an excerpt plan, generated
// here from the rules as the engine checked them, after their predicates are expanded: for each
// presented field, the patterns the rules match it with, and each rule's condition on it as an
// and/or of those patterns. Everything else a rule asks (e.event.action == ..., another field) is
// taken to hold, which can only make a writer keep an excerpt the rule then does not need.
//
// The engine reads a presented field as the text kept followed by its excerpts (withPresented).
// That gives an expression the verdict it would have on the whole text only when its condition
// on the field is monotone, a match making it no less true, and when none of its patterns can
// match across the separator between the text and an excerpt. A condition for which either does
// not hold is left out of the plan, ExcerptPlanWarnings says why, and the engine shows that
// expression the field as written, without excerpts: whether an expression reads a field's
// excerpts is decided here, by fieldCondition, for the plan and for evaluation alike.

// presentedFields are the fields excerpts extend, by their path from the event variable.
var presentedFields = map[string][]string{
	textscan.FieldPromptText:      {"prompt", "text"},
	textscan.FieldToolResultText:  {"gen_ai", "tool", "call", "result_text"},
	textscan.FieldToolDescription: {"gen_ai", "tool", "description"},
	textscan.FieldCommandOutput:   {"command", "output"},
}

// ExcerptSeparator is what the engine puts between a presented field's text and each of its
// excerpts: a newline, U+2026 and a newline. No pattern the plan holds can match across it.
const ExcerptSeparator = "\n…\n"

// ExcerptPlanSkip is a rule's condition on a presented field that the plan leaves out.
type ExcerptPlanSkip struct {
	RuleID, Field, Reason string
}

func (s ExcerptPlanSkip) String() string {
	return fmt.Sprintf("%s: %s", s.RuleID, s.warning())
}

func (s ExcerptPlanSkip) warning() string {
	return fmt.Sprintf("its condition on e.%s %s, so it reads the field as written: no excerpt is kept for it past a writer's cut", s.Field, s.Reason)
}

// ExcerptPlan generates the excerpt plan of rules, which must have been validated (every rule a
// loader returns has). It also returns the conditions it left out.
func ExcerptPlan(rules []*Rule) (*textscan.Plan, []ExcerptPlanSkip, error) {
	b := planBuilder{fields: map[string]*textscan.PlanField{}, index: map[string]map[string]int{}}
	for _, rule := range rules {
		compiled, err := Compile(rule)
		if err != nil {
			return nil, nil, fmt.Errorf("rule %s: %w", rule.ID, err)
		}
		exprs := compiled.CheckedExpressions()
		for i, ast := range exprs {
			id := rule.ID
			if rule.Correlation != nil {
				id += "/" + rule.Correlation.Steps[i].ID
			}
			for _, field := range textscan.Fields {
				b.add(id, field, ast.NativeRep().Expr())
			}
		}
	}
	plan := &textscan.Plan{EngineSpec: SupportedSpec, Fields: b.fields}
	plan.Seal()
	return plan, b.skipped, nil
}

// ExcerptPlanWarnings returns what of rule's conditions on presented fields an excerpt plan
// leaves out, for `beacon rules lint`, or why no plan can be made of the rule.
func ExcerptPlanWarnings(rule *Rule) ([]string, error) {
	_, skipped, err := ExcerptPlan([]*Rule{rule})
	if err != nil {
		return nil, fmt.Errorf("no excerpt plan can be made of it: %w", err)
	}
	out := make([]string, len(skipped))
	for i, s := range skipped {
		out[i] = s.warning()
	}
	return out, nil
}

type planBuilder struct {
	fields  map[string]*textscan.PlanField
	index   map[string]map[string]int // field -> pattern -> its index
	skipped []ExcerptPlanSkip
}

// add adds what the expression of rule id asks of field.
func (b *planBuilder) add(id, field string, e celast.Expr) {
	cond, reads, skip := fieldCondition(field, e)
	switch {
	case !reads:
		return
	case skip != "":
		b.skipped = append(b.skipped, ExcerptPlanSkip{RuleID: id, Field: field, Reason: skip})
		return
	}
	pf := b.fields[field]
	if pf == nil {
		pf = &textscan.PlanField{}
		b.fields[field] = pf
		b.index[field] = map[string]int{}
	}
	pf.Rules = append(pf.Rules, textscan.PlanRule{ID: id, When: b.when(field, cond)})
}

// fieldCondition reads expression e's condition on a presented field. reads reports whether e
// reads the field at all; skip, when it does, is why the plan leaves the condition out, or "".
// It is the one decision of which expressions see a field's excerpts: the plan holds e's
// condition, so a writer keeps excerpts for it, exactly when the engine presents the field to e
// with its excerpts (presentedTo).
func fieldCondition(field string, e celast.Expr) (c cond, reads bool, skip string) {
	r := condReader{path: presentedFields[field]}
	c = r.read(e, true)
	switch {
	case !r.reads:
		return c, false, ""
	case r.problem != "":
		return c, true, r.problem
	case c.always:
		return c, true, "can hold without any of its patterns matching"
	}
	for _, p := range r.patterns {
		if reason := unpresentable(p); reason != "" {
			return c, true, fmt.Sprintf("uses the pattern %q, which %s", p, reason)
		}
	}
	return c, true, ""
}

// fieldSet is a set of presented fields, a bit for each by its place in textscan.Fields.
type fieldSet uint8

func (s fieldSet) has(field string) bool {
	return s&fieldBit(field) != 0
}

func fieldBit(field string) fieldSet {
	return 1 << slices.Index(textscan.Fields, field)
}

// presentedTo returns the fields expression e reads with their excerpts: those whose condition
// the plan holds. e reads every other field as written.
func presentedTo(e celast.Expr) fieldSet {
	var s fieldSet
	for _, field := range textscan.Fields {
		if _, reads, skip := fieldCondition(field, e); reads && skip == "" {
			s |= fieldBit(field)
		}
	}
	return s
}

// when is a condition with its patterns numbered in the field's list.
func (b *planBuilder) when(field string, c cond) textscan.Cond {
	if c.pattern != "" {
		i, ok := b.index[field][c.pattern]
		if !ok {
			i = len(b.fields[field].Patterns)
			b.fields[field].Patterns = append(b.fields[field].Patterns, c.pattern)
			b.index[field][c.pattern] = i
		}
		return textscan.Pattern(i)
	}
	subs := make([]textscan.Cond, len(c.subs))
	for i, sub := range c.subs {
		subs[i] = b.when(field, sub)
	}
	if c.or {
		return textscan.Cond{Or: subs}
	}
	return textscan.Cond{And: subs}
}

// cond is a condition on one field: always true, a pattern matching it, or an && (an || when or
// is set) of conditions.
type cond struct {
	always  bool
	pattern string
	or      bool
	subs    []cond
}

var always = cond{always: true}

func and(subs ...cond) cond {
	var keep []cond
	for _, s := range subs {
		switch {
		case s.always:
		case !s.or && s.pattern == "":
			keep = append(keep, s.subs...)
		default:
			keep = append(keep, s)
		}
	}
	switch len(keep) {
	case 0:
		return always
	case 1:
		return keep[0]
	}
	return cond{subs: keep}
}

func or(subs ...cond) cond {
	var keep []cond
	for _, s := range subs {
		switch {
		case s.always:
			return always
		case s.or:
			keep = append(keep, s.subs...)
		default:
			keep = append(keep, s)
		}
	}
	if len(keep) == 1 {
		return keep[0]
	}
	return cond{or: true, subs: keep}
}

// condReader reads an expression's condition on the field at path. reads is set when the
// expression reads the field at all, and problem when it reads it other than a plan can follow.
type condReader struct {
	path     []string
	reads    bool
	problem  string
	patterns []string
}

// read returns e's condition on the field, taking whatever else it asks to hold. positive is
// false under a negation, where a match of the field's would make e less true.
func (r *condReader) read(e celast.Expr, positive bool) cond {
	if !r.mentions(e) {
		return always
	}
	if e.Kind() == celast.CallKind {
		call := e.AsCall()
		args := call.Args()
		switch fn := call.FunctionName(); fn {
		case operators.LogicalAnd, operators.LogicalOr:
			subs := make([]cond, len(args))
			for i, arg := range args {
				subs[i] = r.read(arg, positive)
			}
			if fn == operators.LogicalAnd {
				return and(subs...)
			}
			return or(subs...)
		case operators.LogicalNot:
			r.read(args[0], !positive)
			return always
		case "matches":
			text, pattern := args[0], celast.Expr(nil)
			if call.IsMemberFunction() {
				text, pattern = call.Target(), args[0]
			} else if len(args) == 2 {
				pattern = args[1]
			}
			if pattern != nil && r.isField(text) && !r.mentions(pattern) {
				return r.match(pattern, positive, false)
			}
		case "contains":
			if call.IsMemberFunction() && len(args) == 1 && r.isField(call.Target()) && !r.mentions(args[0]) {
				return r.match(args[0], positive, true)
			}
		case operators.Equals, operators.NotEquals:
			// Comparing the field with "" asks whether it is empty, which the presented field
			// is exactly when the field is: excerpts follow only a text that was kept.
			if len(args) == 2 && (r.isField(args[0]) && isEmptyString(args[1]) || r.isField(args[1]) && isEmptyString(args[0])) {
				return always
			}
		}
	}
	if e.Kind() == celast.SelectKind && e.AsSelect().IsTestOnly() {
		return always // has(e.prompt.text)
	}
	r.fail("is read other than by matches() or contains() with a constant")
	return always
}

// match is the condition that the field matches the constant pattern (or holds the constant
// substring) e.
func (r *condReader) match(e celast.Expr, positive, substring bool) cond {
	text, ok := stringLiteral(e)
	if !ok {
		r.fail("is matched against a pattern that is not a constant")
		return always
	}
	if !positive {
		r.fail("is negated: a match must make the rule no less true")
		return always
	}
	if substring {
		text = regexp.QuoteMeta(text)
	}
	if !slices.Contains(r.patterns, text) {
		r.patterns = append(r.patterns, text)
	}
	return cond{pattern: text}
}

func (r *condReader) fail(problem string) {
	if r.problem == "" {
		r.problem = problem
	}
}

// mentions reports whether e reads the field anywhere, and records that the expression does.
func (r *condReader) mentions(e celast.Expr) bool {
	found := false
	celast.PreOrderVisit(e, celast.NewExprVisitor(func(sub celast.Expr) {
		if !found && r.isField(sub) {
			found = true
		}
	}))
	if found {
		r.reads = true
	}
	return found
}

// isField reports whether e selects the field: e.prompt.text, not has(e.prompt.text).
func (r *condReader) isField(e celast.Expr) bool {
	for i := len(r.path) - 1; i >= 0; i-- {
		if e.Kind() != celast.SelectKind || e.AsSelect().IsTestOnly() || e.AsSelect().FieldName() != r.path[i] {
			return false
		}
		e = e.AsSelect().Operand()
	}
	return e.Kind() == celast.IdentKind && e.AsIdent() == eventVar
}

func isEmptyString(e celast.Expr) bool {
	s, ok := stringLiteral(e)
	return ok && s == ""
}

// unpresentable says why a pattern cannot be asked of a presented field, or "" when it can: it
// asserts where a line or the text begins or ends, which an excerpt's edges would fake, or a
// match of it can read the separator's U+2026.
func unpresentable(pattern string) string {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return "does not compile"
	}
	if anchored(re) {
		return "asserts where a line or the text begins or ends"
	}
	prog, err := syntax.Compile(re.Simplify())
	if err != nil {
		return "does not compile"
	}
	if crossesSeparator(prog) {
		return fmt.Sprintf("can match into or across the separator (%q) between a field's text and its excerpts", ExcerptSeparator)
	}
	return ""
}

func anchored(re *syntax.Regexp) bool {
	switch re.Op {
	case syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText, syntax.OpEndText:
		return true
	}
	return slices.ContainsFunc(re.Sub, anchored)
}

// crossesSeparator reports whether a match of prog can read the separator's U+2026 and then end,
// or go on past the separator into the excerpt. A match that reads it started before the
// separator, in any state (whatever text came before), and read its newline, or starts at the
// U+2026. An empty-width assertion is taken to hold. Both only widen what it finds, so a pattern
// it clears cannot join or end a match inside the separator. (A newline alone is what the field's
// own text and an excerpt's edges have beside them already: a writer's cut ends in
// "...[truncated]", and an excerpt starts and ends at white space.)
func crossesSeparator(prog *syntax.Prog) bool {
	var anywhere []uint32
	for pc := range prog.Inst {
		anywhere = append(anywhere, uint32(pc))
	}
	sep := []rune(ExcerptSeparator)
	afterNewline := runeStates(prog, step(prog, runeStates(prog, anywhere), sep[0]))
	afterEllipsis := step(prog, append(afterNewline, runeStates(prog, closure(prog, uint32(prog.Start), nil))...), sep[1])
	if len(afterEllipsis) == 0 {
		return false
	}
	for _, pc := range afterEllipsis {
		if prog.Inst[pc].Op == syntax.InstMatch {
			return true
		}
	}
	return len(step(prog, runeStates(prog, afterEllipsis), sep[2])) > 0
}

// step returns the instructions reached from states by reading r.
func step(prog *syntax.Prog, states []uint32, r rune) []uint32 {
	var next []uint32
	for _, pc := range states {
		if inst := prog.Inst[pc]; inst.MatchRune(r) {
			next = closure(prog, inst.Out, next)
		}
	}
	return next
}

// closure appends to out the instructions reachable from pc without reading a rune.
func closure(prog *syntax.Prog, pc uint32, out []uint32) []uint32 {
	stack := []uint32{pc}
	for len(stack) > 0 {
		pc, stack = stack[len(stack)-1], stack[:len(stack)-1]
		if slices.Contains(out, pc) {
			continue
		}
		out = append(out, pc)
		inst := prog.Inst[pc]
		switch inst.Op {
		case syntax.InstAlt, syntax.InstAltMatch:
			stack = append(stack, inst.Out, inst.Arg)
		case syntax.InstCapture, syntax.InstEmptyWidth, syntax.InstNop:
			stack = append(stack, inst.Out)
		}
	}
	return out
}

// runeStates keeps the instructions that read a rune.
func runeStates(prog *syntax.Prog, pcs []uint32) []uint32 {
	out := pcs[:0]
	for _, pc := range pcs {
		switch prog.Inst[pc].Op {
		case syntax.InstRune, syntax.InstRune1, syntax.InstRuneAny, syntax.InstRuneAnyNotNL:
			out = append(out, pc)
		}
	}
	return out
}
