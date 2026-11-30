package threatrules

import (
	"regexp"
	"strings"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/textscan"
)

// A prefilter asks whether a text contains each of a pattern's literals (atoms), and a scan asks
// that of the same few texts for every pattern of every rule: on real command lines, some 690
// pattern questions an event about twenty distinct texts (the line, a few spans, the words),
// each answered by its own substring searches, which together read a hundred times the text
// there was. Here the question is turned round. Every atom of every stored pattern is numbered
// in the pattern table (regexcall.go), and a text is read once, by an automaton over the table
// (textscan.Automaton) that reports which atoms it holds (textAtoms). A prefilter is then a few
// bit tests.

// atomsFor returns an automaton to read texts with. Atoms numbered after it was built are not
// in it and are searched for in the text instead (textAtoms.holds), so it is rebuilt only when
// enough have been added (stale): a process compiles its rules and then evaluates, and a test
// that compiles a pattern between evaluations does not rebuild for each.
func atomsFor() *textscan.Automaton {
	if a := patternTable.built.Load(); !stale(a, int(patternTable.count.Load())) {
		return a
	}
	patternTable.mu.Lock()
	defer patternTable.mu.Unlock()
	if a := patternTable.built.Load(); !stale(a, len(patternTable.atoms)) {
		return a
	}
	a := textscan.BuildAutomaton(patternTable.atoms)
	patternTable.built.Store(a)
	return a
}

// stale reports whether an automaton misses enough of the n atoms numbered to be rebuilt.
func stale(a *textscan.Automaton, n int) bool {
	return a == nil || n-a.N() >= max(32, a.N()/8)
}

// textAtoms is what a scan knows of one text of one event: which atoms it holds, and the answer
// of every pattern that was run on it, since a third of the questions an event is asked are the
// same pattern on the same text from another rule.
type textAtoms struct {
	text string
	auto *textscan.Automaton
	// present has a bit for each atom of auto the text holds, by number from 0.
	present []uint64
	// canon is the text's canonical form, worked out when the text is not ASCII, or when an atom
	// the automaton does not know has to be searched for.
	canon   string
	canonOK bool
	ran     []patternRun
}

type patternRun struct {
	re      *regexp.Regexp
	matched bool
}

func (t *textAtoms) canonical() string {
	if !t.canonOK {
		t.canon, t.canonOK = textscan.Canon(t.text), true
	}
	return t.canon
}

// holds reports whether the text holds the atom of a prefilter.
func (t *textAtoms) holds(p *textscan.Prefilter) bool {
	id := p.ID
	if id == 0 || int(id) > t.auto.N() {
		return strings.Contains(t.canonical(), p.Atom)
	}
	id--
	return t.present[id>>6]&(1<<(id&63)) != 0
}

// matches runs a pattern on the text, once.
func (t *textAtoms) matches(re *regexp.Regexp) bool {
	for i := range t.ran {
		if t.ran[i].re == re {
			return t.ran[i].matched
		}
	}
	matched := re.MatchString(t.text)
	t.ran = append(t.ran, patternRun{re: re, matched: matched})
	return matched
}

// plainText is a text whose atoms nothing has read: every atom a prefilter asks of it is searched
// for, as every atom was before the automaton. It is how a matches() call reads a text it is
// handed outside an event's activation, and how the prefilter tests ask the walker a scan runs.
func plainText(s string) *textAtoms {
	return &textAtoms{text: s, auto: &noAtoms}
}

// noAtoms is an automaton that knows no atom.
var noAtoms textscan.Automaton
