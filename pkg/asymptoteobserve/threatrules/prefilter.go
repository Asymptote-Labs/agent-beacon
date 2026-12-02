package threatrules

import "github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/textscan"

// A pattern's prefilter (textscan.Prefilter) is a necessary condition for it to match, over the
// literal strings, atoms, a text must contain: when it does not hold, the regex is not run.
// TestPrefilterIsSound and FuzzPrefilterIsSound check the one property results depend on: a regex
// never matches a text its prefilter rejects. They ask it through holds, the walker a scan runs, of
// a text with no atoms read (plainText).

// holds reports whether the prefilter holds for a text: whether the text holds its atoms, read by
// the scan's automaton or searched for (textAtoms.holds).
func holds(p *textscan.Prefilter, t *textAtoms) bool {
	switch p.Op {
	case textscan.OpAtom:
		return t.holds(p)
	case textscan.OpAnd:
		for _, s := range p.Subs {
			if !holds(s, t) {
				return false
			}
		}
		return true
	case textscan.OpOr:
		for _, s := range p.Subs {
			if holds(s, t) {
				return true
			}
		}
		return false
	}
	return true
}
