package textscan

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"math"
	mrand "math/rand/v2"
	"regexp"
	"regexp/syntax"
	"slices"
	"sync"
	"sync/atomic"
	"unicode/utf8"
)

// A writer keeps only the first few kilobytes of a prompt, a tool description or a tool result,
// and a rule reads only what it kept: an instruction written past the cut would never be matched.
// Before it cuts such a text, the writer hands the whole of it, redacted, to a Finder, which keeps
// a small excerpt around each match past the cut of a pattern some rule needs, and only when that
// rule's whole condition on the field holds of the whole text. The engine then reads the field as
// the text kept followed by its excerpts, so a rule's verdict is the one it would have on the
// whole text (threatrules.withDerivedFields), while the log keeps text only from events that
// would be findings.
//
// Finding a match is three steps. A pattern's prefilter names the literals every match holds
// (prefilter.go); its rarest set of them are its anchors, found in one pass of an automaton over
// the text. Around each anchor, a region as wide as a match can reach is asked the whole
// prefilter (most anchors in ordinary text are not near the rest of the literals); and the
// regions left are confirmed by the regex. The literals alone prove nothing at this size: in a
// mebibyte of ordinary text every content pattern's prefilter holds. A window per literal hit
// would be worse: a crafted text can hold thousands of hits for one pattern, crowding out the one
// that matters. One confirmed match per pattern is all a rule ever needs, and no decoy can take
// its place.
//
// What decoys can spend is time, so the work is bounded: a rule's patterns are asked rarest first
// and an && stops at its first false operand, regions that overlap are merged so the regex reads
// each byte of a region once, the text read is capped past the cut (budget), the regex input at
// a multiple of that, and the regions of a pattern are visited in an order drawn from a key this
// process chose, so a text cannot put its payload where the budget runs out. A search a budget
// stopped says so (Result.Complete).

// Excerpt is a piece of a field's whole redacted text a writer keeps past its cut.
type Excerpt struct {
	Field string
	// Offset is the byte offset of the excerpt in the field's whole redacted text.
	Offset int
	// Text is that text from Offset, with every run of white space longer than foldRun bytes cut
	// to its first foldRun bytes when Folded.
	Text   string
	Folded bool
}

// Result is what Find found in one field.
type Result struct {
	Excerpts []Excerpt
	// Scanned is how many bytes of the whole text were read; less than its length when the
	// budget stopped the read.
	Scanned int
	// Complete is false when a budget, or a match too long to region, stopped the search before
	// every rule's condition on the field was decided, or when an excerpt a rule needed did not
	// fit.
	Complete bool
	// Matched reports whether the condition of some rule holds of the whole text and not of the
	// head alone: whether excerpts were wanted, kept or not.
	Matched bool
	// Candidates counts the regions the patterns' regexes were asked about. Thousands in one text
	// are a sign it was built to spend the budget.
	Candidates int
}

const (
	// regionMargin is how far past a match's longest reach a region extends on each side.
	regionMargin = 64
	// snapReach is how far an edge moves to land at white space.
	snapReach = 256
	// excerptMargin is the context kept on each side of a match, for a reader.
	excerptMargin = 128
	// maxExcerpt bounds an excerpt whose match is no longer.
	maxExcerpt = 1 << 10
	// foldRun is what a run of white space in a folded excerpt is cut to, and foldAbove the match
	// length past which an excerpt is folded.
	foldRun   = 64
	foldAbove = 1 << 10
	// MaxExcerptBytes bounds the excerpts of one event, counted as JSON escapes them, and
	// MaxExcerpts their number in one field. An engine drops what is over either.
	MaxExcerptBytes = 8 << 10
	MaxExcerpts     = 16
	// MaxExcerptText bounds one excerpt's text: the string limit a writer cuts every string at.
	MaxExcerptText = 4 << 10
	// regexPerByte bounds the regex input of a search at this multiple of the bytes it read.
	regexPerByte = 4
)

// Finder finds the excerpts of a plan. It is safe for concurrent use.
type Finder struct {
	plan   string
	fields map[string]*fieldScan
}

type fieldScan struct {
	patterns []*scanPattern
	rules    []PlanRule
	// anchors reads every pattern's anchors at once; anchorOf[atom] are the patterns an atom
	// anchors, and anchorRunes[atom] its length in runes.
	anchors     *Automaton
	anchorOf    [][]int32
	anchorRunes []int
}

type scanPattern struct {
	re *regexp.Regexp
	// pf is the pattern's prefilter with its atoms numbered from 1 in local, which reads a
	// region for them.
	pf    *Prefilter
	local *Automaton
	// span is the longest a match reaches in units (span.go); token is set when that bound does
	// not hold through a long run of what is not white space. whole is set for a pattern with no
	// anchor or no bound, which is searched for across the text.
	span  int
	token bool
	whole bool
}

// NewFinder compiles a plan's patterns.
func NewFinder(plan *Plan) (*Finder, error) {
	f := &Finder{plan: plan.Short(), fields: map[string]*fieldScan{}}
	for name, field := range plan.Fields {
		fs := &fieldScan{rules: field.Rules}
		var anchorAtoms []string
		ids := map[string]int{}
		for i, text := range field.Patterns {
			p, anchors, err := compileScanPattern(text)
			if err != nil {
				return nil, fmt.Errorf("%s: pattern %d: %w", name, i, err)
			}
			fs.patterns = append(fs.patterns, p)
			for _, atom := range anchors {
				id, ok := ids[atom]
				if !ok {
					id = len(anchorAtoms)
					ids[atom] = id
					anchorAtoms = append(anchorAtoms, atom)
					fs.anchorOf = append(fs.anchorOf, nil)
					fs.anchorRunes = append(fs.anchorRunes, utf8.RuneCountInString(atom))
				}
				fs.anchorOf[id] = append(fs.anchorOf[id], int32(i))
			}
		}
		fs.anchors = BuildAutomaton(anchorAtoms)
		f.fields[name] = fs
	}
	return f, nil
}

// Plan is the short digest of the plan the finder was built from, as an event records it.
func (f *Finder) Plan() string { return f.plan }

// Reads reports whether the plan has a rule on field.
func (f *Finder) Reads(field string) bool {
	fs := f.fields[field]
	return fs != nil && len(fs.rules) > 0
}

func compileScanPattern(text string) (*scanPattern, []string, error) {
	re, err := regexp.Compile(text)
	if err != nil {
		return nil, nil, err
	}
	parsed, err := syntax.Parse(text, syntax.Perl)
	if err != nil {
		return nil, nil, err
	}
	pf := analyze(parsed).match()
	p := &scanPattern{re: re, pf: numberLocally(pf)}
	atoms := pf.Atoms(nil)
	p.local = BuildAutomaton(atoms)
	units, token, bounded := span(parsed)
	anchors, _, anchored := anchorSet(pf)
	if !bounded || !anchored {
		p.whole = true
		return p, nil, nil
	}
	p.span, p.token = units, token
	return p, anchors, nil
}

// numberLocally returns a copy of pf whose atoms are numbered from 1 in the order Atoms lists
// them.
func numberLocally(pf *Prefilter) *Prefilter {
	ids := map[string]uint32{}
	for i, atom := range pf.Atoms(nil) {
		ids[atom] = uint32(i + 1)
	}
	var cp func(p *Prefilter) *Prefilter
	cp = func(p *Prefilter) *Prefilter {
		out := &Prefilter{Op: p.Op, Atom: p.Atom, ID: ids[p.Atom]}
		for _, s := range p.Subs {
			out.Subs = append(out.Subs, cp(s))
		}
		return out
	}
	return cp(pf)
}

// holdsBits reports whether a locally numbered prefilter holds of a text whose atoms are present.
func holdsBits(p *Prefilter, present []uint64) bool {
	switch p.Op {
	case OpAtom:
		id := p.ID - 1
		return present[id>>6]&(1<<(id&63)) != 0
	case OpAnd:
		for _, s := range p.Subs {
			if !holdsBits(s, present) {
				return false
			}
		}
		return true
	case OpOr:
		for _, s := range p.Subs {
			if holdsBits(s, present) {
				return true
			}
		}
		return false
	}
	return true
}

// anchorSet returns a set of atoms one of which every match of the prefilter's pattern holds,
// chosen to be rare: an && takes its rarest operand's set, an || the union of each operand's.
// ok is false when there is none (an operand of an || implies nothing).
func anchorSet(p *Prefilter) (atoms []string, cost float64, ok bool) {
	switch p.Op {
	case OpAtom:
		return []string{p.Atom}, atomCost(p.Atom), true
	case OpAnd:
		for _, s := range p.Subs {
			if a, c, ok := anchorSet(s); ok && (atoms == nil || c < cost) {
				atoms, cost = a, c
			}
		}
		return atoms, cost, atoms != nil
	case OpOr:
		for _, s := range p.Subs {
			a, c, ok := anchorSet(s)
			if !ok {
				return nil, 0, false
			}
			atoms, cost = append(atoms, a...), cost+c
		}
		return atoms, cost, true
	}
	return nil, 0, false
}

// atomCost estimates how often an atom occurs in ordinary text: a longer atom is rarer.
func atomCost(atom string) float64 {
	cost := 1.0
	for range min(len(atom), 8) {
		cost /= 16
	}
	return cost
}

// key orders the regions a search visits. It is drawn once per process, so a text cannot be built
// to put its payload where a budget stops a search, and searches draws a fresh order from it for
// each search.
var (
	key      = sync.OnceValue(func() uint64 { var b [8]byte; _, _ = rand.Read(b[:]); return binary.LittleEndian.Uint64(b[:]) })
	searches atomic.Uint64
)

// Reach is how far into full a Find with head and budget reads, the excerpts it keeps included.
// Past it Find reads only whether full goes on, so a prefix of full's redaction that runs past
// Reach, and agrees with the whole redaction that far (asymptoteobserve redacts a prefix so for
// CleanString), gives the result the whole redaction does. 0 means all of full, as a budget of 0
// does.
func Reach(head string, budget int) int {
	if budget <= 0 || budget > math.MaxInt-len(head)-excerptMargin {
		return 0
	}
	// The text read ends at len(head)+budget, and an excerpt at most excerptMargin past the match
	// it is kept for (window).
	return len(head) + budget + excerptMargin
}

// Find returns the excerpts of full, the whole redacted text of a field, that the plan's rules on
// the field need beside head, the text of the field as the writer keeps it (cut, and redacted as
// rules read it). budget bounds how far past len(head) full is read; 0 reads all of it. room
// bounds the excerpts' size as JSON escapes them. ok is false when the plan has no rule on the
// field.
func (f *Finder) Find(field, head, full string, budget, room int) (res Result, ok bool) {
	fs := f.fields[field]
	if fs == nil || len(fs.rules) == 0 {
		return Result{}, false
	}
	text := full
	if budget > 0 && len(head)+budget < len(full) {
		text = full[:runeStart(full, len(head)+budget)]
	}
	s := &search{
		fs:        fs,
		head:      head,
		text:      text,
		full:      full,
		covered:   len(text) == len(full),
		regexLeft: regexPerByte * max(len(text), 64<<10),
		states:    make([]patternState, len(fs.patterns)),
		rng:       mrand.New(mrand.NewPCG(key(), searches.Add(1))),
	}
	res = Result{Scanned: len(text), Complete: true}
	var windows []window
	for _, rule := range fs.rules {
		verdict, witness := s.eval(rule.When)
		switch verdict {
		case unknown:
			res.Complete = false
			continue
		case no:
			continue
		}
		if len(witness) == 0 {
			continue
		}
		res.Matched = true
		next := windows
		for _, i := range witness {
			next = addWindow(next, s.window(s.states[i].match))
		}
		if len(next) > MaxExcerpts || excerptsSize(full, next) > room {
			res.Complete = false
			continue
		}
		windows = next
	}
	for _, w := range windows {
		text, folded := full[w.start:w.end], false
		if w.fold {
			text, folded = foldSpaces(text)
		}
		res.Excerpts = append(res.Excerpts, Excerpt{Field: field, Offset: w.start, Text: text, Folded: folded})
	}
	res.Candidates = s.candidates
	return res, true
}

type tri uint8

const (
	unknown tri = iota
	no
	yes
)

type patternState struct {
	done   bool
	status tri
	// match is where the pattern matched the whole text when it did not match the head.
	match [2]int
	found bool
	// head is 1 once the pattern was asked of the head and did not match it, 2 when it did.
	head uint8
}

// search is one Find: what is known of each pattern so far.
type search struct {
	fs               *fieldScan
	head, text, full string
	covered          bool
	headCanon        string
	headCanonOK      bool
	hits             [][]int // per pattern, the start and end of each anchor, flattened
	hitsRead         bool
	states           []patternState
	regexLeft        int
	candidates       int
	rng              *mrand.Rand
	present          []uint64
}

// eval decides a condition. witness lists the patterns it rests on that matched past the head.
func (s *search) eval(c Cond) (tri, []int) {
	switch {
	case c.P != nil:
		v := s.pattern(*c.P)
		if v == yes && s.states[*c.P].found {
			return yes, []int{*c.P}
		}
		return v, nil
	case len(c.And) > 0:
		result, witness := yes, []int(nil)
		for _, sub := range s.cheapestFirst(c.And) {
			v, w := s.eval(sub)
			switch v {
			case no:
				return no, nil
			case unknown:
				result = unknown
			default:
				witness = append(witness, w...)
			}
		}
		if result != yes {
			return result, nil
		}
		return yes, witness
	default:
		result := no
		for _, sub := range s.cheapestFirst(c.Or) {
			v, w := s.eval(sub)
			if v == yes {
				return yes, w
			}
			if v == unknown {
				result = unknown
			}
		}
		return result, nil
	}
}

// cheapestFirst orders the operands of an && or || so that the ones decided soonest, and with
// the fewest anchors in the text, are asked first.
func (s *search) cheapestFirst(conds []Cond) []Cond {
	if len(conds) < 2 {
		return conds
	}
	costs := make([]int, len(conds))
	order := make([]int, len(conds))
	for i, c := range conds {
		costs[i], order[i] = s.cost(c), i
	}
	slices.SortStableFunc(order, func(a, b int) int { return costs[a] - costs[b] })
	out := make([]Cond, len(conds))
	for i, j := range order {
		out[i] = conds[j]
	}
	return out
}

// cost estimates the work of deciding a condition: none for a pattern already decided or matching
// the head, the anchors found for the rest, and the text's length for one searched whole.
func (s *search) cost(c Cond) int {
	if c.P == nil {
		total := 0
		for _, sub := range append(c.And, c.Or...) {
			total += s.cost(sub)
		}
		return total
	}
	i := *c.P
	if st := s.states[i]; st.done {
		return 0
	}
	if s.matchesHead(i) {
		return 0
	}
	if s.fs.patterns[i].whole {
		return len(s.text)
	}
	s.readHits()
	return len(s.hits[i]) / 2
}

func (s *search) canonHead() string {
	if !s.headCanonOK {
		s.headCanon, s.headCanonOK = Canon(s.head), true
	}
	return s.headCanon
}

// matchesHead reports, once, whether pattern i matches the head.
func (s *search) matchesHead(i int) bool {
	st := &s.states[i]
	if st.head == 0 {
		p := s.fs.patterns[i]
		st.head = 1
		if p.pf.HoldsIn(s.canonHead()) && p.re.MatchString(s.head) {
			st.head = 2
		}
	}
	return st.head == 2
}

// readHits finds every anchor in the text, once.
func (s *search) readHits() {
	if s.hitsRead {
		return
	}
	s.hitsRead = true
	s.hits = make([][]int, len(s.fs.patterns))
	s.fs.anchors.Hits(s.text, func(atom uint32, end int) {
		start := end
		for range s.fs.anchorRunes[atom] {
			_, n := utf8.DecodeLastRuneInString(s.text[:start])
			start -= n
		}
		for _, p := range s.fs.anchorOf[atom] {
			s.hits[p] = append(s.hits[p], start, end)
		}
	})
}

// pattern decides whether pattern i matches the whole text, once.
func (s *search) pattern(i int) tri {
	st := &s.states[i]
	if st.done {
		return st.status
	}
	st.done = true
	if s.matchesHead(i) {
		st.status = yes
		return yes
	}
	st.status = s.searchPattern(i)
	return st.status
}

// region is a span of the text a pattern is confirmed in. An edge is hard when it lies inside a
// run of what is not white space: a match there may lean on the cut (a \b the text does not
// have), and a match through the run may reach past it.
type region struct {
	start, end         int
	hardStart, hardEnd bool
}

func (s *search) searchPattern(i int) tri {
	p := s.fs.patterns[i]
	var regions []region
	// A match through a run of what is not white space can reach past a region that ends inside
	// the run, so a pattern that has one is not decided false where such a region was dropped.
	undecided := !s.covered
	if p.whole {
		regions = []region{{start: 0, end: len(s.text), hardEnd: !s.covered}}
	} else {
		s.readHits()
		var cutShort bool
		regions, cutShort = s.regions(p, s.hits[i])
		undecided = undecided || cutShort
		s.candidates += len(regions)
	}
	s.rng.Shuffle(len(regions), func(a, b int) { regions[a], regions[b] = regions[b], regions[a] })
	for _, r := range regions {
		if r.end-r.start > s.regexLeft {
			return unknown
		}
		s.regexLeft -= r.end - r.start
		if a, b, ok := s.confirm(p, r); ok {
			s.states[i].match, s.states[i].found = [2]int{a, b}, true
			return yes
		}
		if p.token && (r.hardStart || r.hardEnd) {
			undecided = true
		}
	}
	if undecided {
		return unknown
	}
	return no
}

// regions turns the anchors of a pattern into the merged regions its matches through them lie
// in, and keeps those whose text holds the pattern's whole prefilter. cutShort reports a region
// it left out that a match through a long run of what is not white space could reach past.
func (s *search) regions(p *scanPattern, hits []int) (kept []region, cutShort bool) {
	reach := p.span + regionMargin
	var merged []region
	for h := 0; h+1 < len(hits); h += 2 {
		start, hardStart := snapStart(s.text, walkBack(s.text, hits[h], reach))
		end, hardEnd := snapEnd(s.text, walkForward(s.text, hits[h+1], reach))
		if end == len(s.text) && !s.covered {
			hardEnd = true
		}
		if n := len(merged); n > 0 && start <= merged[n-1].end {
			last := &merged[n-1]
			if start < last.start {
				last.start, last.hardStart = start, hardStart
			}
			if end > last.end {
				last.end, last.hardEnd = end, hardEnd
			}
			continue
		}
		merged = append(merged, region{start: start, end: end, hardStart: hardStart, hardEnd: hardEnd})
	}
	words := (p.local.N() + 63) / 64
	if cap(s.present) < words {
		s.present = make([]uint64, words)
	}
	present := s.present[:words]
	kept = merged[:0]
	for _, r := range merged {
		clear(present)
		p.local.ReadAny(s.text[r.start:r.end], present)
		if holdsBits(p.pf, present) {
			kept = append(kept, r)
		} else if p.token && (r.hardStart || r.hardEnd) {
			cutShort = true
		}
	}
	return kept, cutShort
}

// confirm runs the regex on a region and returns the first match that does not lean on a hard
// edge.
func (s *search) confirm(p *scanPattern, r region) (int, int, bool) {
	from := r.start
	for from <= r.end {
		loc := p.re.FindStringIndex(s.text[from:r.end])
		if loc == nil {
			return 0, 0, false
		}
		a, b := from+loc[0], from+loc[1]
		if (a == r.start && r.hardStart) || (b == r.end && r.hardEnd) {
			if a >= r.end {
				return 0, 0, false
			}
			_, n := utf8.DecodeRuneInString(s.text[a:])
			from = a + n
			continue
		}
		return a, b, true
	}
	return 0, 0, false
}

// walkBack returns the offset units before pos, counting a run of white space as one unit and a
// character as one.
func walkBack(text string, pos, units int) int {
	for ; units > 0 && pos > 0; units-- {
		if isSpace(text[pos-1]) {
			for pos > 0 && isSpace(text[pos-1]) {
				pos--
			}
			continue
		}
		_, n := utf8.DecodeLastRuneInString(text[:pos])
		pos -= n
	}
	return pos
}

// walkForward is walkBack the other way.
func walkForward(text string, pos, units int) int {
	for ; units > 0 && pos < len(text); units-- {
		if isSpace(text[pos]) {
			for pos < len(text) && isSpace(text[pos]) {
				pos++
			}
			continue
		}
		_, n := utf8.DecodeRuneInString(text[pos:])
		pos += n
	}
	return pos
}

// snapStart moves a region's start back to just after white space, within snapReach bytes. hard
// is set when there is none: the region then starts inside a run of what is not white space.
func snapStart(text string, pos int) (int, bool) {
	for i := pos; i >= max(0, pos-snapReach); i-- {
		if i == 0 || isSpace(text[i-1]) {
			return i, false
		}
	}
	return runeStart(text, pos), true
}

// snapEnd moves a region's end forward to white space, within snapReach bytes.
func snapEnd(text string, pos int) (int, bool) {
	for i := pos; i <= min(len(text), pos+snapReach); i++ {
		if i == len(text) || isSpace(text[i]) {
			return i, false
		}
	}
	return runeStart(text, pos), true
}

// runeStart is i, or the start of the character i falls in.
func runeStart(text string, i int) int {
	for i > 0 && i < len(text) && !utf8.RuneStart(text[i]) {
		i--
	}
	return i
}

// window is an excerpt's span of the whole text.
type window struct {
	start, end int
	fold       bool
}

// window is the excerpt kept for a match: the match and up to excerptMargin bytes each side,
// starting and ending at white space where the text has some near, at most maxExcerpt bytes
// unless the match alone is longer. A match longer than foldAbove is folded.
func (s *search) window(match [2]int) window {
	a, b := match[0], match[1]
	text := s.full
	start, end := runeStart(text, max(0, a-excerptMargin)), runeStart(text, min(len(text), b+excerptMargin))
	for i := start; i < a; i++ {
		if isSpace(text[i]) {
			start = i + 1
			break
		}
	}
	if start > a {
		start = a
	}
	for i := end; i > b; i-- {
		if isSpace(text[i-1]) {
			end = i - 1
			break
		}
	}
	if end < b {
		end = b
	}
	if room := maxExcerpt - (b - a); end-start > maxExcerpt {
		room = max(room, 0)
		left := min(a-start, room/2)
		right := min(end-b, room-left)
		left = min(a-start, room-right)
		start, end = runeStart(text, a-left), runeStart(text, b+right)
		if end < b {
			end = b
		}
	}
	return window{start: start, end: end, fold: b-a > foldAbove}
}

// addWindow adds w to windows, sorted by start, merging the ones that overlap or touch.
func addWindow(windows []window, w window) []window {
	out := make([]window, 0, len(windows)+1)
	placed := false
	for _, x := range windows {
		switch {
		case x.end < w.start:
			out = append(out, x)
		case w.end < x.start:
			if !placed {
				out, placed = append(out, w), true
			}
			out = append(out, x)
		default:
			w = window{start: min(w.start, x.start), end: max(w.end, x.end), fold: w.fold || x.fold}
		}
	}
	if !placed {
		out = append(out, w)
		slices.SortFunc(out, func(a, b window) int { return a.start - b.start })
	}
	return out
}

// excerptsSize is the size of the excerpts' text as JSON escapes it, or more than any room when one
// is longer than MaxExcerptText.
func excerptsSize(full string, windows []window) int {
	total := 0
	for _, w := range windows {
		text := full[w.start:w.end]
		if w.fold {
			text, _ = foldSpaces(text)
		}
		if len(text) > MaxExcerptText {
			return 1 << 30
		}
		total += EscapedLen(text)
	}
	return total
}

// EscapedLen is the length of s as encoding/json writes it inside a string, at most: a control
// character, <, >, &, U+2028 and U+2029 take six bytes, a quote or backslash two, and an invalid
// byte becomes the six of \ufffd.
func EscapedLen(s string) int {
	n := 0
	for i := 0; i < len(s); {
		c := s[i]
		if c < utf8.RuneSelf {
			switch {
			case c == '"' || c == '\\' || c == '\n' || c == '\r' || c == '\t':
				n += 2
			case c < 0x20 || c == '<' || c == '>' || c == '&':
				n += 6
			default:
				n++
			}
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size == 1, r == '\u2028', r == '\u2029':
			n += 6
		default:
			n += size
		}
		i += size
	}
	return n
}

// foldSpaces cuts every run of white space longer than foldRun bytes to its first foldRun bytes.
// A match of \s+, or of \s{0,k} for k up to foldRun, holds across the folded run as it did
// across the whole one; a bounded gap such as .{0,40} only gets shorter, which can make a pattern
// match where it did not, never the other way.
func foldSpaces(text string) (string, bool) {
	var out []byte
	run := 0
	for i := 0; i < len(text); i++ {
		if !isSpace(text[i]) {
			run = 0
		} else if run++; run > foldRun {
			if out == nil {
				out = append(make([]byte, 0, len(text)), text[:i]...)
			}
			continue
		}
		if out != nil {
			out = append(out, text[i])
		}
	}
	if out == nil {
		return text, false
	}
	return string(out), true
}
