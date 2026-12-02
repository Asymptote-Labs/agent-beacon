package asymptoteobserve

import (
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
)

// redactEverySeed seeds every position, which makes a seeded pass what Go's FindAll is.
type redactEverySeed struct{ n int }

func (s *redactEverySeed) seek(int) {}

func (s *redactEverySeed) next(p int) (int, int, bool) { return p, s.n, p <= s.n }

// redactMachinePatterns are the patterns the machine is held to Go's regexp on: every rule's, the
// capture's, and ones for what the rules use little or not at all: empty matches, assertions at
// both ends of lines and texts, nested and repeated groups, lazy and greedy runs, groups Simplify
// removes, folding to non-ASCII runes.
func redactMachinePatterns() []string {
	patterns := []string{
		`a*`, `\b`, `x*?`, `(a|ab)(c|bcd)(d*)`, `(?m)^\s*x$`, `\Bfoo\b`, `(?i)k+`, `(?i)[a-z]+s`, `x*?y`,
		`(a+)+b`, `.`, `(?s).+?z`, `^ab`, `\Aab|b\z`, `(?U)a+`, `[^\n]*$`, `(?i)ſ|K`, `\pL+`, `(a)|b`,
		`(a){0}b(c)?`, `(?:(a)|(b))+`, `(a*)*`, `(?m)$`, `\B`, `(?i)(?:^|\s)--?[a-z]*(?:key|token)(?:=|\s+)(\S+)`,
	}
	for _, rule := range redactionRules {
		patterns = append(patterns, rule.expr)
	}
	return append(patterns, redactAssignedRule().expr)
}

var redactMachineFragments = []string{
	"a", "b", "ab", "c", "d", "x", "y", "z", "\n", " ", "\t", "ſ", "\u212a", "k", "K", "s", "S", "é", "\xff",
	"\xc5", "\xe2\x84", "foo", "FOO", "_", "-", "--", "=", "token", "Key", "secret", "curl -u a:b ", "://",
	"cookie: ", "\"", "'", "?", "&", "eyJ", "sk-", "AKIA", "-----BEGIN ", "abcdefghijklmnopqrstuvwxyz0123",
}

func redactMachineInput(r *rand.Rand) string {
	var b strings.Builder
	for range r.IntN(16) {
		b.WriteString(redactMachineFragments[r.IntN(len(redactMachineFragments))])
	}
	return b.String()
}

// checkRedactMachine compares the machine, started at every position, with Go's FindAll.
func checkRedactMachine(t *testing.T, expr, text string) {
	t.Helper()
	var got [][]int
	redactProgramFor(expr).all(text, &redactEverySeed{n: len(text)}, func(m []int) bool {
		got = append(got, m)
		return true
	})
	want := compiledPattern(expr).FindAllStringSubmatchIndex(text, -1)
	if !slices.EqualFunc(got, want, slices.Equal[[]int]) {
		t.Fatalf("%s on %q: the machine finds %v, Go's regexp %v", expr, text, got, want)
	}
}

// The machine is Go's regexp NFA: started at every position, it finds what FindAll finds, with
// the same submatches, on text with non-ASCII, invalid UTF-8 and the characters that fold to
// ASCII letters.
func TestRedactMachineIsGoRegexp(t *testing.T) {
	r := rand.New(rand.NewPCG(5, 6))
	for _, expr := range redactMachinePatterns() {
		for range 300 {
			checkRedactMachine(t, expr, redactMachineInput(r))
		}
	}
}

func FuzzRedactMachine(f *testing.F) {
	r := rand.New(rand.NewPCG(7, 8))
	patterns := redactMachinePatterns()
	for i := range 64 {
		f.Add(uint16(i), redactMachineInput(r))
	}
	f.Fuzz(func(t *testing.T, pattern uint16, text string) {
		checkRedactMachine(t, patterns[int(pattern)%len(patterns)], text)
	})
}

// redactSeededFragments are redactGateFragments with the needles also spelled with U+017F and
// U+212A, where a folded rule's places are seeded from the folded spelling, and with the starts
// of lines and flags a seeded rule begins around.
var redactSeededFragments = append(slices.Clone(redactGateFragments),
	"\u212a", "\u017f", "to\u212aen", "\u212aey", "api_\u212aey", "\u017fecret", "pa\u017f\u017fword", "coo\u212aie: ",
	"\u017fet-cookie: ", "-H ", "--header=", "\n  ", "x-", "a://", "curl -u ", "-\u017f_token=", "?\u017fecret=",
	"--\u017fecret ", "\"--to\u212aen\", ", "cred\u212a", "\u017f\u212a", "to\u212aen=abc\u017fdef ", "\u017fecret: \"x y\" ",
	"--pa\u017f\u017fword hunter2 ", "https://u:p\u017f@h ", "\u212aey=", "Bearer \u212a", "cur\u212a")

func redactSeededInput(r *rand.Rand) string {
	var b strings.Builder
	for range 1 + r.IntN(14) {
		b.WriteString(redactSeededFragments[r.IntN(len(redactSeededFragments))])
	}
	return b.String()
}

// checkRedactSeeded compares every rule's matches in one text found by a seeded pass, at the
// rule's places or around its needles in the folded spelling, with its whole pattern's. It returns
// how many matches there were, and how many of them were a folded rule's in text holding U+017F or
// U+212A.
func checkRedactSeeded(t *testing.T, text string) (matched, folded int) {
	t.Helper()
	engine := redactEngineFor()
	unfoldable := strings.ContainsAny(text, "\u017f\u212a")
	withBudget(t, 0, -1, func() {
		for i, rule := range redactionRules {
			collect := func(enabled bool) (out [][]int) {
				for m := range rule.matches(&redactGate{value: text, enabled: enabled, engine: engine}, &engine.rules[i]) {
					out = append(out, m)
				}
				return out
			}
			want, got := collect(false), collect(true)
			if !slices.EqualFunc(got, want, slices.Equal[[]int]) {
				t.Fatalf("rule %d (%s) on %q: seeded %v, whole pattern %v", i, rule.expr, text, got, want)
			}
			matched += len(want)
			if unfoldable && rule.needles.folded {
				folded += len(want)
			}
		}
		if gated, all := redactString(text, true), redactString(text, false); gated != all {
			t.Fatalf("seeded redaction of %q = %q, every rule gives %q", text, gated, all)
		}
	})
	return matched, folded
}

// Every rule finds, in one pass seeded where its matches can begin, what its whole pattern finds:
// on random text built around its needles, and on text holding characters that fold to s and k.
func TestRedactSeededMatchesTheWholePatterns(t *testing.T) {
	r := rand.New(rand.NewPCG(9, 10))
	matched, folded := 0, 0
	for range 3000 {
		m, f := checkRedactSeeded(t, redactSeededInput(r))
		matched, folded = matched+m, folded+f
	}
	// The texts have to reach the patterns, the folded rules' in text that folds too, for the
	// comparison to mean anything.
	if matched < 1000 || folded < 600 {
		t.Fatalf("only %d matches across every rule, %d of folded rules in text that folds", matched, folded)
	}
}

func FuzzRedactSeeded(f *testing.F) {
	r := rand.New(rand.NewPCG(11, 12))
	for range 64 {
		f.Add(redactSeededInput(r))
	}
	f.Fuzz(func(t *testing.T, text string) {
		checkRedactSeeded(t, text)
	})
}
