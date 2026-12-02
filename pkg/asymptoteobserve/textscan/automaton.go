package textscan

import "unicode/utf8"

// Automaton is an Aho-Corasick automaton over a list of canonical atoms: it reads a text a byte
// at a time and reports every atom that ends at each byte. It is built with every transition
// filled in, so a byte is one table lookup, over the bytes the atoms use (class) rather than all
// 256. A lowercase ASCII letter reads as its uppercase, which is its canonical form, so a text of
// ASCII alone is read as it is written.
//
// The threat-rules engine reads an event's texts with one over every atom of its stored patterns
// and asks prefilters of what it found; the excerpt finder reads a long text with one over the
// anchors of its patterns and asks where they are.
type Automaton struct {
	n       int
	classes int32
	class   [256]uint16
	next    []int32  // next[state*classes+class]
	ends    []bool   // ends[state]: an atom ends here
	first   []int32  // first[state]..first[state+1] in found
	found   []uint32 // the atoms that end at each state, numbered from 0
}

// N is the number of atoms the automaton knows: atoms[0:N] of the list it was built from.
func (a *Automaton) N() int { return a.n }

// BuildAutomaton builds the automaton over atoms, which are canonical (Canon); an atom's number
// is its index.
func BuildAutomaton(atoms []string) *Automaton {
	a := &Automaton{n: len(atoms), classes: 1}
	for _, atom := range atoms {
		for i := 0; i < len(atom); i++ {
			if b := atom[i]; a.class[b] == 0 {
				a.class[b] = uint16(a.classes)
				a.classes++
			}
		}
	}
	for b := byte('a'); b <= 'z'; b++ {
		a.class[b] = a.class[b-'a'+'A']
	}
	// The trie: state 0 is the start, and a transition not yet known is -1.
	nc := a.classes
	row := func() {
		for range nc {
			a.next = append(a.next, -1)
		}
	}
	row()
	var own [][]uint32
	own = append(own, nil)
	for id, atom := range atoms {
		state := int32(0)
		for i := 0; i < len(atom); i++ {
			at := state*nc + int32(a.class[atom[i]])
			if a.next[at] < 0 {
				a.next[at] = int32(len(own))
				row()
				own = append(own, nil)
			}
			state = a.next[at]
		}
		own[state] = append(own[state], uint32(id))
	}
	// Breadth first: a state's failure state is nearer the start, so it is complete when the
	// state is reached, and the state takes over its transitions and its atoms.
	states := int32(len(own))
	fail := make([]int32, states)
	queue := make([]int32, 0, states)
	for c := range nc {
		if s := a.next[c]; s < 0 {
			a.next[c] = 0
		} else {
			queue = append(queue, s)
		}
	}
	for head := 0; head < len(queue); head++ {
		s := queue[head]
		own[s] = append(own[s], own[fail[s]]...)
		for c := range nc {
			t := a.next[s*nc+c]
			if t < 0 {
				a.next[s*nc+c] = a.next[fail[s]*nc+c]
				continue
			}
			fail[t] = a.next[fail[s]*nc+c]
			queue = append(queue, t)
		}
	}
	a.ends, a.first = make([]bool, states), make([]int32, states+1)
	for s, ids := range own {
		a.ends[s] = len(ids) > 0
		a.first[s] = int32(len(a.found))
		a.found = append(a.found, ids...)
	}
	a.first[states] = int32(len(a.found))
	return a
}

// Read sets, in present, the bit of every atom canonical text holds. With raw set, text is as
// it is written and is read only while it is ASCII: at the first other byte read stops and
// reports false, and the caller reads the text's canonical form instead.
func (a *Automaton) Read(text string, raw bool, present []uint64) bool {
	state, nc := int32(0), a.classes
	for i := 0; i < len(text); i++ {
		b := text[i]
		if raw && b >= utf8.RuneSelf {
			return false
		}
		state = a.next[state*nc+int32(a.class[b])]
		if a.ends[state] {
			for _, id := range a.found[a.first[state]:a.first[state+1]] {
				present[id>>6] |= 1 << (id & 63)
			}
		}
	}
	return true
}

// Hits reads text as it is written, canonicalizing a rune outside ASCII as it goes, and calls hit
// for every atom that ends in it, with the offset in text just past the rune the atom ends in.
// Canonicalizing is a per-rune mapping, so an atom of k runes covers the k runes of text before
// that offset.
func (a *Automaton) Hits(text string, hit func(atom uint32, end int)) {
	state, nc := int32(0), a.classes
	var enc [utf8.UTFMax]byte
	for i := 0; i < len(text); {
		b := text[i]
		if b < utf8.RuneSelf {
			i++
			state = a.next[state*nc+int32(a.class[b])]
			if a.ends[state] {
				for _, id := range a.found[a.first[state]:a.first[state+1]] {
					hit(id, i)
				}
			}
			continue
		}
		r, n := utf8.DecodeRuneInString(text[i:])
		i += n
		for _, c := range enc[:utf8.EncodeRune(enc[:], CanonRune(r))] {
			state = a.next[state*nc+int32(a.class[c])]
			if a.ends[state] {
				for _, id := range a.found[a.first[state]:a.first[state+1]] {
					hit(id, i)
				}
			}
		}
	}
}

// ReadAny sets, in present, the bit of every atom text holds, canonicalizing a rune outside ASCII
// as it goes: Read of Canon(text), without making it.
func (a *Automaton) ReadAny(text string, present []uint64) {
	if a.Read(text, true, present) {
		return
	}
	a.Hits(text, func(id uint32, _ int) { present[id>>6] |= 1 << (id & 63) })
}
