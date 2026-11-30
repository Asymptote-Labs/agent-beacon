package textscan

import (
	"regexp/syntax"
	"unicode"
)

// maxSpan bounds the span a pattern is searched for around its anchors. A pattern whose matches
// can be longer is searched for across the whole text instead.
const maxSpan = 8 << 10

// isSpace reports whether c is white space as RE2's \s means it: \t, \n, \f, \r or a space. (\v
// is not, so \S+ is a run the walker can bound; [[:space:]] holds \v and is searched for whole.)
func isSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\f' || c == '\r' }

// spaceRunes are the runes isSpace accepts.
var spaceRunes = [...]rune{'\t', '\n', '\f', '\r', ' '}

// runKind is what an unbounded repeat repeats, as the region walker sees it.
type runKind uint8

const (
	runOther runKind = iota // anything else: a match can be any length, so the whole text is searched
	runSpace                // white space only: a run the walker counts as one
	runToken                // no white space at all: a run that ends at white space
)

// span returns how long a match of re can be in units, where a unit is a character of text, or a
// whole run of white space: an unbounded repeat of white space counts once, and so does an
// unbounded repeat of what is not white space, which sets token. ok is false when a match has no
// such bound: a repeat of anything that can be both, or of more than one character, or more than
// maxSpan.
//
// The bound is what makes a region around an anchor hold every match through it: the region
// walker counts each run of white space in the text as one unit, so a match of at most n units
// lies within n units either side of any part of it. A run of what is not white space is not
// counted that way, so a match through a long one can reach past its region; the region then
// ends inside the run (finder.go, hard edges).
func span(re *syntax.Regexp) (units int, token, ok bool) {
	switch re.Op {
	case syntax.OpNoMatch, syntax.OpEmptyMatch, syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText,
		syntax.OpEndText, syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		return 0, false, true
	case syntax.OpLiteral:
		return len(re.Rune), false, len(re.Rune) <= maxSpan
	case syntax.OpCharClass, syntax.OpAnyCharNotNL, syntax.OpAnyChar:
		return 1, false, true
	case syntax.OpCapture, syntax.OpQuest:
		return span(re.Sub[0])
	case syntax.OpStar, syntax.OpPlus:
		return repeatRun(re.Sub[0])
	case syntax.OpRepeat:
		if re.Max < 0 {
			return repeatRun(re.Sub[0])
		}
		n, token, ok := span(re.Sub[0])
		if !ok || n*re.Max > maxSpan {
			return 0, false, false
		}
		return n * re.Max, token, true
	case syntax.OpConcat:
		for _, sub := range re.Sub {
			n, t, ok := span(sub)
			if !ok {
				return 0, false, false
			}
			units, token = units+n, token || t
		}
		return units, token, units <= maxSpan
	case syntax.OpAlternate:
		for _, sub := range re.Sub {
			n, t, ok := span(sub)
			if !ok {
				return 0, false, false
			}
			units, token = max(units, n), token || t
		}
		return units, token, true
	}
	return 0, false, false
}

// repeatRun is the span of an unbounded repeat of sub.
func repeatRun(sub *syntax.Regexp) (units int, token, ok bool) {
	switch runOf(sub) {
	case runSpace:
		return 1, false, true
	case runToken:
		return 1, true, true
	}
	return 0, false, false
}

// runOf classifies the one character sub matches, if it matches one.
func runOf(sub *syntax.Regexp) runKind {
	for sub.Op == syntax.OpCapture {
		sub = sub.Sub[0]
	}
	var ranges []rune
	switch sub.Op {
	case syntax.OpCharClass:
		ranges = sub.Rune
	case syntax.OpLiteral:
		if len(sub.Rune) != 1 {
			return runOther
		}
		r := sub.Rune[0]
		ranges = []rune{r, r}
		if sub.Flags&syntax.FoldCase != 0 {
			for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
				ranges = append(ranges, f, f)
			}
		}
	default:
		return runOther
	}
	spaces, others := false, false
	for i := 0; i+1 < len(ranges); i += 2 {
		lo, hi := ranges[i], ranges[i+1]
		in := 0
		for _, c := range spaceRunes {
			if lo <= c && c <= hi {
				in++
			}
		}
		spaces = spaces || in > 0
		others = others || int64(hi)-int64(lo)+1 > int64(in)
	}
	switch {
	case spaces && !others:
		return runSpace
	case !spaces:
		return runToken
	}
	return runOther
}
