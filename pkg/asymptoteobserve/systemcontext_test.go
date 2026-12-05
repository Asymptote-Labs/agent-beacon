package asymptoteobserve

import (
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestSplitContextReadsBackAsTheText(t *testing.T) {
	for _, text := range []string{"one line", "a\n\nb\n", "aaaa\nbbbb\n\ncc"} {
		if got := strings.Join(splitContext(text, 10), "\n"); got != text {
			t.Errorf("splitContext(%q) reads back as %q", text, got)
		}
	}
	// A line over the limit is cut at character boundaries into overlapping pieces, so every span of
	// it up to the overlap (4 bytes at a limit of 10) is whole in one piece.
	for _, text := range []string{"abcdefghijklmnopqrstuvwxyz0123456789", "short\n" + strings.Repeat("aé", 12) + "\nend", strings.Repeat("x", 25) + "\n\nyy"} {
		parts := splitContext(text, 10)
		for _, part := range parts {
			if len(part) > 10 || !utf8.ValidString(part) {
				t.Fatalf("splitContext(%q) part %q: over the limit or not UTF-8", text, part)
			}
		}
		for _, line := range strings.Split(text, "\n") {
			for i := 0; i+4 <= len(line); i++ {
				span := line[i : i+4]
				if utf8.ValidString(span) && !slices.ContainsFunc(parts, func(p string) bool { return strings.Contains(p, span) }) {
					t.Errorf("splitContext(%q) = %q: no part holds %q", text, parts, span)
				}
			}
		}
	}
}

// ContextCost is what ApplyContext charges a text against ContextBudget: texts whose costs add up
// to the budget are recorded whole, and one byte more of text is cut.
func TestContextCostIsWhatApplyContextCharges(t *testing.T) {
	line := strings.Repeat("<instruction> & ", 200) // escaped and over ContextPartLimit
	var texts []string
	used := 0
	for used+ContextCost(line) <= ContextBudget {
		texts = append(texts, line)
		used += ContextCost(line)
	}
	// Fill the rest with texts of one part each, which cost their length plus two quotes.
	for ContextBudget-used > 1002+100 {
		texts = append(texts, strings.Repeat("y", 1000))
		used += 1002
	}
	filler := strings.Repeat("x", ContextBudget-used-2)
	if ContextCost(filler) != ContextBudget-used {
		t.Fatalf("ContextCost(filler) = %d, want %d", ContextCost(filler), ContextBudget-used)
	}
	var whole, over Event
	if !ApplyContext(&whole, SystemContextSystemPrompt, SystemContextSourceAPIRequest, append(slices.Clone(texts), filler)) || whole.Content.Truncated {
		t.Fatalf("texts costing exactly the budget were cut: %+v", whole.Content)
	}
	if !ApplyContext(&over, SystemContextSystemPrompt, SystemContextSourceAPIRequest, append(slices.Clone(texts), filler+"x")) || !over.Content.Truncated {
		t.Fatalf("texts costing one byte over the budget were recorded whole: %+v", over.Content)
	}
}
