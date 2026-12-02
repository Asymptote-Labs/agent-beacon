// Package textscan reads texts for the literals of regular expressions: the fold-canonical form a
// case-insensitive pattern compares text in, the prefilter a pattern implies (the literals a text
// must hold for it to match), an Aho-Corasick automaton over those literals, and the finder that
// keeps rule-matched excerpts of a text a writer cuts.
//
// It is a leaf: it imports only the standard library. The threat-rules engine reads event texts
// with it, and every writer of the runtime log (the hook adapter among them, which must stay
// small and must not link CEL) finds excerpts with it, so both use one implementation.
package textscan

import (
	"regexp/syntax"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// A Prefilter is a necessary condition for a regex to match, over the literal strings the text
// must contain: when it does not hold, the regex cannot match and is not run. Rule regexes are
// long case-insensitive alternations with bounded gaps (`(ignore|disregard)\s+...\s+(rules)`),
// the slowest case for Go's regexp, which walks the text rune by rune, case-folding each one; most
// texts contain none of a rule's literals, and a substring search rejects them at memory speed.
// This is RE2's FilteredRE2 idea, derived mechanically from each pattern as it is compiled.
//
// Atoms and text are compared in fold-canonical form: every rune is replaced by the smallest rune
// of its Unicode simple-fold orbit, the equivalence Go's regexp uses for (?i). Canonicalizing is a
// per-rune mapping, so a substring of the text maps to a substring of its canonical form, and two
// runes match under (?i) exactly when their canonical forms are equal. A plain lowercase would not
// do: (?i)s matches ſ (U+017F), which no lowercasing turns into s. Case-sensitive patterns are
// compared the same way, which only makes their prefilter weaker, never wrong.
//
// The threat-rules tests TestPrefilterIsSound and FuzzPrefilterIsSound check the one property
// results depend on: a regex never matches a text its prefilter rejects.
type Prefilter struct {
	Op   Op
	Atom string // canonical; Op == OpAtom
	// ID is a number its owner gives the atom (the threat-rules pattern table numbers the atoms
	// of every stored pattern), 0 until then.
	ID   uint32
	Subs []*Prefilter
}

// Op is what a Prefilter node asks.
type Op uint8

const (
	OpTrue Op = iota // no constraint: the regex must run
	OpAtom           // the canonical text contains Atom
	OpAnd
	OpOr
)

// maxExact bounds the exact-string sets carried through concatenation and alternation.
const maxExact = 16

// Always is the prefilter of a pattern that implies no literal.
var Always = &Prefilter{Op: OpTrue}

// CompilePrefilter derives the prefilter of a pattern, parsed as regexp.Compile parses it. Its
// atoms have no ID.
func CompilePrefilter(pattern string) (*Prefilter, error) {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return nil, err
	}
	return analyze(re).match(), nil
}

// HoldsIn reports whether the prefilter holds for a text in fold-canonical form, searching it for
// each atom asked.
func (p *Prefilter) HoldsIn(canonical string) bool {
	switch p.Op {
	case OpAtom:
		return strings.Contains(canonical, p.Atom)
	case OpAnd:
		for _, s := range p.Subs {
			if !s.HoldsIn(canonical) {
				return false
			}
		}
		return true
	case OpOr:
		for _, s := range p.Subs {
			if s.HoldsIn(canonical) {
				return true
			}
		}
		return false
	}
	return true
}

// Atoms appends the atoms of the prefilter to out, each once, in the order they are first met.
func (p *Prefilter) Atoms(out []string) []string {
	if p.Op == OpAtom {
		if !slices.Contains(out, p.Atom) {
			out = append(out, p.Atom)
		}
		return out
	}
	for _, s := range p.Subs {
		out = s.Atoms(out)
	}
	return out
}

// pfInfo is what a subexpression tells about the text it matches: either the exact set of
// canonical strings it can match (exact != nil), or a prefilter it implies.
type pfInfo struct {
	exact map[string]bool
	pf    *Prefilter
}

func exactly(ss ...string) pfInfo {
	m := make(map[string]bool, len(ss))
	for _, s := range ss {
		m[s] = true
	}
	return pfInfo{exact: m}
}

// match turns an exact set into a prefilter: the text contains one of the strings. The empty
// string is contained in every text, so a set holding it does not constrain.
func (in pfInfo) match() *Prefilter {
	if in.exact == nil {
		return in.pf
	}
	if in.exact[""] {
		return Always
	}
	atoms := make([]string, 0, len(in.exact))
	for s := range in.exact {
		atoms = append(atoms, s)
	}
	slices.Sort(atoms) // a stable order, so a rule's work does not vary between runs
	subs := make([]*Prefilter, len(atoms))
	for i, s := range atoms {
		subs[i] = &Prefilter{Op: OpAtom, Atom: s}
	}
	return anyOf(subs...)
}

func analyze(re *syntax.Regexp) pfInfo {
	switch re.Op {
	case syntax.OpLiteral:
		return exactly(CanonRunes(re.Rune))
	case syntax.OpCharClass:
		// A small class is the set of its runes; a wide one (including every negated class)
		// does not constrain.
		var rs []string
		for i := 0; i+1 < len(re.Rune); i += 2 {
			if re.Rune[i+1]-re.Rune[i] >= 4 || len(rs) >= 4 {
				return pfInfo{pf: Always}
			}
			for r := re.Rune[i]; r <= re.Rune[i+1]; r++ {
				rs = append(rs, string(CanonRune(r)))
			}
		}
		return exactly(rs...)
	case syntax.OpEmptyMatch, syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText, syntax.OpEndText,
		syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		return exactly("")
	case syntax.OpCapture:
		return analyze(re.Sub[0])
	case syntax.OpPlus:
		return pfInfo{pf: analyze(re.Sub[0]).match()}
	case syntax.OpRepeat:
		if re.Min == 0 {
			return pfInfo{pf: Always}
		}
		return pfInfo{pf: analyze(re.Sub[0]).match()}
	case syntax.OpConcat:
		return concat(re.Sub)
	case syntax.OpAlternate:
		subs := make([]pfInfo, len(re.Sub))
		exact := map[string]bool{}
		for i, s := range re.Sub {
			subs[i] = analyze(s)
			if exact != nil && subs[i].exact != nil && len(exact)+len(subs[i].exact) <= maxExact {
				for k := range subs[i].exact {
					exact[k] = true
				}
			} else {
				exact = nil
			}
		}
		if exact != nil {
			return pfInfo{exact: exact}
		}
		pfs := make([]*Prefilter, len(subs))
		for i, s := range subs {
			pfs[i] = s.match()
		}
		return pfInfo{pf: anyOf(pfs...)}
	}
	// OpAnyChar, OpAnyCharNotNL, OpStar, OpQuest, OpNoMatch: no constraint.
	return pfInfo{pf: Always}
}

// concat carries exact sets through a concatenation as their cross product while it stays small;
// whatever cannot stay exact becomes a conjunct.
func concat(subs []*syntax.Regexp) pfInfo {
	var conj []*Prefilter
	cur := map[string]bool{"": true}
	for _, s := range subs {
		in := analyze(s)
		if in.exact != nil && len(cur)*len(in.exact) <= maxExact {
			next := make(map[string]bool, len(cur)*len(in.exact))
			for a := range cur {
				for b := range in.exact {
					next[a+b] = true
				}
			}
			cur = next
			continue
		}
		conj = append(conj, pfInfo{exact: cur}.match())
		if in.exact != nil {
			cur = in.exact
		} else {
			conj = append(conj, in.pf)
			cur = map[string]bool{"": true}
		}
	}
	if len(conj) == 0 {
		return pfInfo{exact: cur}
	}
	conj = append(conj, pfInfo{exact: cur}.match())
	return pfInfo{pf: allOf(conj...)}
}

func allOf(subs ...*Prefilter) *Prefilter {
	var keep []*Prefilter
	for _, s := range subs {
		switch s.Op {
		case OpTrue:
		case OpAnd:
			keep = append(keep, s.Subs...)
		default:
			keep = append(keep, s)
		}
	}
	switch len(keep) {
	case 0:
		return Always
	case 1:
		return keep[0]
	}
	return &Prefilter{Op: OpAnd, Subs: keep}
}

func anyOf(subs ...*Prefilter) *Prefilter {
	var keep []*Prefilter
	for _, s := range subs {
		switch s.Op {
		case OpTrue:
			return Always
		case OpOr:
			keep = append(keep, s.Subs...)
		default:
			keep = append(keep, s)
		}
	}
	switch len(keep) {
	case 0:
		return Always
	case 1:
		return keep[0]
	}
	return &Prefilter{Op: OpOr, Subs: keep}
}

// CanonRune is the smallest rune of r's simple-fold orbit.
func CanonRune(r rune) rune {
	if r < utf8.RuneSelf {
		if 'a' <= r && r <= 'z' {
			return r - 'a' + 'A'
		}
		return r
	}
	m := r
	for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
		m = min(m, f)
	}
	return m
}

// CanonRunes is rs in fold-canonical form.
func CanonRunes(rs []rune) string {
	var b strings.Builder
	for _, r := range rs {
		b.WriteRune(CanonRune(r))
	}
	return b.String()
}

// Canon is s in fold-canonical form. Invalid UTF-8 becomes U+FFFD, as regexp decodes it.
func Canon(s string) string {
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); {
		c := s[i]
		if c < utf8.RuneSelf {
			if 'a' <= c && c <= 'z' {
				c -= 'a' - 'A'
			}
			b = append(b, c)
			i++
			continue
		}
		r, n := utf8.DecodeRuneInString(s[i:])
		b = utf8.AppendRune(b, CanonRune(r))
		i += n
	}
	return string(b)
}
