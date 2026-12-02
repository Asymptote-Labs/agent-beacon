package asymptoteobserve

import (
	"regexp/syntax"
	"sort"
	"strings"
	"sync"
	"unicode/utf8"
)

// This file finds a rule's matches in one pass over the text that starts the rule's whole pattern
// only where a match can begin: its seeds.
//
// Go's regexp starts a pattern at one place (anchored) or at every position (FindAll). Anchored at
// each of many places, a pattern that reads on to the end of its line or run reads that stretch
// once per place, which can be quadratic in the text; so past a budget redactionRule.matches used
// to run the whole pattern over the rest of the text instead. Go's regexp has no DFA, and its NFA
// starts a thread at every position: a case-insensitive label rule cost about 200 ns a byte of the
// text whether a needle was near or not. The budget counted the text from each place to the end, so
// any text of more than a few hundred kilobytes with a few dozen needles in it went over it, and a
// megabyte of documentation took over a second to redact, mostly between the needles.
//
// redactMachine is Go's NFA (regexp/exec.go: leftmost-first, the same submatches), with two
// changes: a thread starts only at a seed, and where no thread is alive the pass jumps to the next
// seed without reading the text between. Threads that reach the same instruction at the same byte
// are one thread, as in any NFA, so places whose patterns read on over the same stretch read it
// once together: the pass reads each byte at most once per search, and only near a seed. Every
// match of a rule begins at one of its places (redactionRule.matches), so the matches are
// FindAll's. TestRedactMachineIsGoRegexp and FuzzRedactMachine hold the machine to Go's regexp,
// and TestRedactSeededMatchesTheWholePatterns and FuzzRedactSeeded the seeds to every rule's
// whole pattern.

// redactEndOfText is the rune the machine reads past either end of the text, as Go's regexp does.
const redactEndOfText rune = -1

// redactProgram is a rule's whole pattern compiled as Go's regexp compiles it, for redactMachine.
type redactProgram struct {
	prog *syntax.Prog
	// cond is what every match requires where it begins (Prog.StartCond).
	cond syntax.EmptyOp
	// ncap is how many submatch indexes the machine tracks, and nmatch how many a match has, as
	// FindStringSubmatchIndex returns it: a group Simplify removed is -1.
	ncap, nmatch int
	// takes is, per instruction that reads a rune, the ASCII bytes it takes: reading a byte of
	// ASCII text is one lookup, where Go's regexp folds case for every rune a folded pattern reads.
	takes    [][2]uint64
	machines sync.Pool
}

// redactPrograms holds every program compiled so far, by expression.
var redactPrograms sync.Map

// redactProgramFor compiles expr the first time it is asked for.
func redactProgramFor(expr string) *redactProgram {
	if p, ok := redactPrograms.Load(expr); ok {
		return p.(*redactProgram)
	}
	parsed, err := syntax.Parse(expr, syntax.Perl)
	if err != nil {
		panic(err)
	}
	nmatch := 2 * (parsed.MaxCap() + 1)
	prog, err := syntax.Compile(parsed.Simplify())
	if err != nil {
		panic(err)
	}
	p := &redactProgram{prog: prog, cond: prog.StartCond(), ncap: prog.NumCap, nmatch: nmatch, takes: make([][2]uint64, len(prog.Inst))}
	for pc := range prog.Inst {
		for c := range rune(utf8.RuneSelf) {
			if takesRune(&prog.Inst[pc], c) {
				p.takes[pc][c>>6] |= 1 << (c & 63)
			}
		}
	}
	loaded, _ := redactPrograms.LoadOrStore(expr, p)
	return loaded.(*redactProgram)
}

// takesRune reports whether inst, an instruction that reads a rune, takes c, as Go's regexp
// machine decides it.
func takesRune(inst *syntax.Inst, c rune) bool {
	switch inst.Op {
	case syntax.InstRune:
		return inst.MatchRune(c)
	case syntax.InstRune1:
		return c == inst.Rune[0]
	case syntax.InstRuneAny:
		return true
	case syntax.InstRuneAnyNotNL:
		return c != '\n'
	}
	return false
}

// redactSeeds says where a search may start a thread. seek begins a search at pos; next returns the
// first stretch [from, to] of positions where a match can begin with to at or after p, which the
// search asks for with p never going back. A stretch may begin before p, where p is then a seed.
type redactSeeds interface {
	seek(pos int)
	next(p int) (from, to int, ok bool)
}

// redactMachine runs one program. A thread is an instruction and its submatch indexes; the queues
// hold them in priority order, at most one per instruction.
type redactMachine struct {
	p        *redactProgram
	q0, q1   redactQueue
	matchcap []int
	start    []int // a new thread's submatch indexes: all -1 but where it starts
	matched  bool
}

type redactQueue struct {
	sparse []uint32
	dense  []redactThread
	caps   []int // ncap indexes per dense entry
}

// redactThread is an instruction added to a queue. Only an instruction that reads a rune or
// matches is a thread that runs; the others mark that the instruction was followed already.
type redactThread struct {
	pc   uint32
	runs bool
}

func (p *redactProgram) machine() *redactMachine {
	if m, ok := p.machines.Get().(*redactMachine); ok {
		return m
	}
	n := len(p.prog.Inst)
	m := &redactMachine{p: p, matchcap: make([]int, p.ncap), start: make([]int, p.ncap)}
	for _, q := range []*redactQueue{&m.q0, &m.q1} {
		q.sparse = make([]uint32, n)
		q.dense = make([]redactThread, 0, n)
		q.caps = make([]int, n*p.ncap)
	}
	return m
}

// all yields what FindAllStringSubmatchIndex(t, -1) of the program's pattern returns, for a
// pattern whose every match begins at a seed.
func (p *redactProgram) all(t string, seeds redactSeeds, yield func([]int) bool) {
	m := p.machine()
	defer p.machines.Put(m)
	// Go's allMatches: an empty match right after the previous match is skipped, and the search
	// after an empty match starts a rune later.
	prevEnd := -1
	for pos := 0; pos <= len(t); {
		match := m.find(t, pos, seeds)
		if match == nil {
			return
		}
		accept := true
		if match[1] == pos {
			accept = match[0] != prevEnd
			if _, w := utf8.DecodeRuneInString(t[pos:]); w > 0 {
				pos += w
			} else {
				pos = len(t) + 1
			}
		} else {
			pos = match[1]
		}
		prevEnd = match[1]
		if accept && !yield(match) {
			return
		}
	}
}

// find returns the match FindStringSubmatchIndex would return searching t from pos, with every
// index into t, for a pattern whose every match begins at a seed; or nil.
func (m *redactMachine) find(t string, pos int, seeds redactSeeds) []int {
	p := m.p
	if p.cond == ^syntax.EmptyOp(0) {
		return nil
	}
	seeds.seek(pos)
	from, to, ok := seeds.next(pos)
	if !ok {
		return nil
	}
	m.matched = false
	for i := range m.matchcap {
		m.matchcap[i] = -1
	}
	for i := range m.start {
		m.start[i] = -1
	}
	runq, nextq := &m.q0, &m.q1
	at := max(pos, from)
	r, w := redactRuneAt(t, at)
	r1, w1 := redactEndOfText, 0
	if w > 0 {
		r1, w1 = redactRuneAt(t, at+w)
	}
	before := redactRuneBefore(t, at)
	read := 0
	for {
		if ok && at > to {
			from, to, ok = seeds.next(at)
		}
		if len(runq.dense) == 0 {
			if m.matched || !ok {
				break
			}
			if at < from {
				// No thread is alive before the next seed: nothing between can be part of a match.
				at = from
				r, w = redactRuneAt(t, at)
				r1, w1 = redactEndOfText, 0
				if w > 0 {
					r1, w1 = redactRuneAt(t, at+w)
				}
				before = redactRuneBefore(t, at)
			}
		}
		if !m.matched && ok && from <= at && at <= to && (p.cond&syntax.EmptyBeginText == 0 || at == 0) {
			m.start[0] = at
			m.add(runq, uint32(p.prog.Start), at, m.start, before, r)
		}
		m.step(runq, nextq, at, at+w, r, r1)
		if w == 0 {
			break
		}
		read += w
		at += w
		before = r
		r, w = r1, w1
		if w > 0 {
			r1, w1 = redactRuneAt(t, at+w)
		}
		runq, nextq = nextq, runq
	}
	runq.dense, nextq.dense = runq.dense[:0], nextq.dense[:0]
	redactWorked(read)
	if !m.matched {
		return nil
	}
	match := make([]int, p.nmatch)
	for i := copy(match, m.matchcap); i < len(match); i++ {
		match[i] = -1
	}
	return match
}

// add follows the instruction pc and the empty-width ones it leads to at pos, between the runes
// before and after, adding a thread with the submatch indexes cap for each instruction that reads
// a rune or matches, in priority order: Go's machine.add.
func (m *redactMachine) add(q *redactQueue, pc uint32, pos int, cap []int, before, after rune) {
	for pc != 0 {
		if j := q.sparse[pc]; j < uint32(len(q.dense)) && q.dense[j].pc == pc {
			return
		}
		j := len(q.dense)
		q.dense = q.dense[:j+1]
		q.dense[j] = redactThread{pc: pc}
		q.sparse[pc] = uint32(j)
		inst := &m.p.prog.Inst[pc]
		switch inst.Op {
		case syntax.InstFail:
			return
		case syntax.InstAlt, syntax.InstAltMatch:
			m.add(q, inst.Out, pos, cap, before, after)
			pc = inst.Arg
		case syntax.InstEmptyWidth:
			if syntax.EmptyOp(inst.Arg)&^syntax.EmptyOpContext(before, after) != 0 {
				return
			}
			pc = inst.Out
		case syntax.InstNop:
			pc = inst.Out
		case syntax.InstCapture:
			if int(inst.Arg) >= len(cap) {
				pc = inst.Out
				continue
			}
			saved := cap[inst.Arg]
			cap[inst.Arg] = pos
			m.add(q, inst.Out, pos, cap, before, after)
			cap[inst.Arg] = saved
			return
		case syntax.InstMatch, syntax.InstRune, syntax.InstRune1, syntax.InstRuneAny, syntax.InstRuneAnyNotNL:
			q.dense[j].runs = true
			n := m.p.ncap
			copy(q.caps[j*n:j*n+n], cap)
			return
		default:
			panic("asymptoteobserve: unhandled regexp instruction")
		}
	}
}

// step runs every thread of runq on the rune c, which lies between pos and nextPos, adding the
// ones that take it to nextq, between c and the rune after it: Go's machine.step, leftmost-first.
func (m *redactMachine) step(runq, nextq *redactQueue, pos, nextPos int, c, after rune) {
	n := m.p.ncap
	for j := 0; j < len(runq.dense); j++ {
		d := runq.dense[j]
		if !d.runs {
			continue
		}
		cap := runq.caps[j*n : j*n+n]
		inst := &m.p.prog.Inst[d.pc]
		var takes bool
		switch {
		case inst.Op == syntax.InstMatch:
			cap[1] = pos
			copy(m.matchcap, cap)
			// The match cuts off every thread after it: they are lower in priority.
			runq.dense = runq.dense[:0]
			m.matched = true
		case uint32(c) < utf8.RuneSelf:
			takes = m.p.takes[d.pc][c>>6]&(1<<(c&63)) != 0
		default:
			takes = takesRune(inst, c)
		}
		if takes {
			m.add(nextq, inst.Out, nextPos, cap, c, after)
		}
	}
	runq.dense = runq.dense[:0]
}

// redactRuneAt is the rune at i and its width, as Go's regexp reads a string: 0 at the end.
func redactRuneAt(t string, i int) (rune, int) {
	if i >= len(t) {
		return redactEndOfText, 0
	}
	if c := t[i]; c < utf8.RuneSelf {
		return rune(c), 1
	}
	return utf8.DecodeRuneInString(t[i:])
}

// redactRuneBefore is the rune that ends at i, as Go's regexp reads the context of a search start.
func redactRuneBefore(t string, i int) rune {
	if i == 0 {
		return redactEndOfText
	}
	if c := t[i-1]; c < utf8.RuneSelf {
		return rune(c)
	}
	r, _ := utf8.DecodeLastRuneInString(t[:i])
	return r
}

// redactPlaces are the seeds of a rule that begins its matches around its needles: the places
// redactionRule.matches tries anchored, for every needle at or after the search's start. They come
// in order: a later needle's place is never before an earlier one's (startFor).
type redactPlaces struct {
	rule     *redactionRule
	engine   *redactEngine
	t        string
	hits     []redactHit
	mask     *idSet
	boundary bool
	from     int // where the search starts
	i        int // the next hit
	label    int // a startParam rule's label place after its `?` or `&`, still to come; -1: none
}

func (s *redactPlaces) seek(pos int) {
	s.from, s.i, s.label = pos, hitsFrom(s.hits, pos), -1
}

func (s *redactPlaces) next(p int) (int, int, bool) {
	for {
		q := s.label
		s.label = -1
		if q < 0 {
			if s.i == len(s.hits) {
				return 0, 0, false
			}
			h := s.hits[s.i]
			s.i++
			if !s.mask.has(h.id) || !s.rule.needles.passes(s.engine, s.t, h, true) {
				continue
			}
			if q = s.rule.startFor(s.t, h, s.from, s.boundary); q < 0 {
				continue
			}
			if s.rule.opensParam(s.t, q) {
				s.label = s.rule.startFor(s.t, h, q+1, s.boundary)
			}
		}
		// A match begins at an ASCII byte: every rule's first byte is one, and on text holding a
		// character a folded rule's first byte can be, the rule is seeded from redactFoldedPlaces.
		if q >= p && q < len(s.t) && s.t[q] < utf8.RuneSelf {
			return q, q, true
		}
	}
}

// redactLines are the seeds of a startLine rule: every position from the start of the line a match
// holding a needle can begin on (lineStartBound) to the needle.
type redactLines struct {
	engine *redactEngine
	t      string
	hits   []redactHit
	mask   *idSet
	set    *redactNeedles
	from   int // where the search starts
	i      int // the next hit
	lines  redactLineStarts
}

func (s *redactLines) seek(pos int) {
	s.from, s.i = pos, hitsFrom(s.hits, pos)
	s.lines = redactLineStarts{t: s.t, scanned: -1}
}

func (s *redactLines) next(p int) (int, int, bool) {
	for s.i < len(s.hits) {
		h := s.hits[s.i]
		s.i++
		if !s.mask.has(h.id) || !s.set.passes(s.engine, s.t, h, true) || h.start < p {
			continue
		}
		return max(s.lines.before(lineStartBound(s.t, h)), s.from), h.start, true
	}
	return 0, 0, false
}

// redactLineStarts finds the start of the line holding a position, for positions that come in
// order: a scan back that reaches the last position asked about stops there, so each byte is read
// once.
type redactLineStarts struct {
	t       string
	scanned int // the last position asked about, or -1
	lineAt  int // the start of its line
}

func (s *redactLineStarts) before(x int) int {
	from := x
	for from > 0 && s.t[from-1] != '\n' && from != s.scanned {
		from--
	}
	redactWorked(x - from)
	if from > 0 && from == s.scanned && s.t[from-1] != '\n' {
		from = s.lineAt
	}
	s.scanned, s.lineAt = x, from
	return from
}

// lineStartBound returns a position at or before every place a startLine match holding h can
// begin: before the needle, an optional `set-`, a quote, whitespace across lines, and a few bytes
// (`=`, `--header`) more. The line holding it starts at or before them too.
func lineStartBound(t string, h redactHit) int {
	b := h.start
	if b >= 4 && strings.EqualFold(t[b-4:b], "set-") {
		b -= 4
	}
	if b > 0 && strings.IndexByte(redactQuotes, t[b-1]) >= 0 {
		b--
	}
	for b > 0 && isRegexpSpace(t[b-1]) {
		b--
	}
	return max(0, b-10)
}

// redactFolded is a text with every U+017F written s and every U+212A written k, the ASCII
// letters a case-insensitive pattern equates them with, and the needles found in it. In text
// holding either, a folded rule's match can hold a needle only this spelling shows: `ſecret=x`.
type redactFolded struct {
	text  string
	hits  []redactHit
	found idSet
	// at holds, in order, each position of text just after a letter written shorter than in the
	// original, and saved the bytes saved up to there.
	at, saved []int
}

func newRedactFolded(engine *redactEngine, t string) *redactFolded {
	f := &redactFolded{}
	b := make([]byte, 0, len(t))
	saved := 0
	for i := 0; i < len(t); {
		switch {
		case strings.HasPrefix(t[i:], "\u017f"):
			b, i, saved = append(b, 's'), i+len("\u017f"), saved+len("\u017f")-1
		case strings.HasPrefix(t[i:], "\u212a"):
			b, i, saved = append(b, 'k'), i+len("\u212a"), saved+len("\u212a")-1
		default:
			j := i + 1
			for j < len(t) && t[j] != 0xc5 && t[j] != 0xe2 {
				j++
			}
			b, i = append(b, t[i:j]...), j
			continue
		}
		f.at, f.saved = append(f.at, len(b)), append(f.saved, saved)
	}
	f.text = string(b)
	redactWorked(len(t))
	f.hits = engine.scanner.scan(f.text, nil, &f.found)
	return f
}

// original returns the position in the original text of x, a position of the folded one.
func (f *redactFolded) original(x int) int {
	if k := sort.SearchInts(f.at, x+1); k > 0 {
		return x + f.saved[k-1]
	}
	return x
}

// redactFoldedPlaces are the seeds of a folded rule on text holding U+017F or U+212A: for every
// needle of the rule in the folded spelling (redactFolded), every position of the stretch a match
// holding it can begin in. The places of the other seeds are word boundaries, and U+017F and
// U+212A are not word characters where the s and k they fold to are; so a label or a URL scheme
// is seeded at each position of the run before its needle, and a match begins where the pattern's
// \b, read on the original text, says.
type redactFoldedPlaces struct {
	rule   *redactionRule
	engine *redactEngine
	folded *redactFolded
	mask   *idSet
	from   int // where the search starts
	i      int // the next hit
	lines  redactLineStarts
}

func (s *redactFoldedPlaces) seek(pos int) {
	f := s.folded
	s.from = pos
	s.i = sort.Search(len(f.hits), func(i int) bool { return f.original(f.hits[i].start) >= pos })
	s.lines = redactLineStarts{t: f.text, scanned: -1}
}

func (s *redactFoldedPlaces) next(p int) (int, int, bool) {
	f := s.folded
	for s.i < len(f.hits) {
		h := f.hits[s.i]
		s.i++
		// The needles' conditions read separators and the bytes of flags and labels, and none of
		// that is a word boundary: they read the folded spelling as the pattern reads the original.
		if !s.mask.has(h.id) || !s.rule.needles.passes(s.engine, f.text, h, true) {
			continue
		}
		from := s.rule.stretchFor(f.text, h, &s.lines)
		if from < 0 {
			continue
		}
		if to := f.original(h.start); to >= p {
			return max(f.original(from), s.from), to, true
		}
	}
	return 0, 0, false
}

// stretchFor returns the first position, in t, of the stretch before h where a match holding h
// can begin, whatever the word boundaries in it are; or -1. The stretch ends at h.
func (rule redactionRule) stretchFor(t string, h redactHit, lines *redactLineStarts) int {
	switch rule.start {
	case startNeedle:
		return h.start - rule.offset
	case startLabel, startScheme, startParam:
		class := &labelClass
		if rule.start == startScheme {
			class = &schemeClass
		}
		run := h.start
		for run > 0 && class[t[run-1]] {
			run--
		}
		redactWorked(h.start - run)
		if rule.start == startParam && run > 0 && (t[run-1] == '?' || t[run-1] == '&') {
			run--
		}
		return run
	case startFlag, startListedFlag:
		return rule.startFor(t, h, 0, false)
	case startLine:
		return lines.before(lineStartBound(t, h))
	}
	panic("asymptoteobserve: no start for a redaction rule")
}
