package asymptoteobserve

import (
	"testing"
	"time"
)

func TestPromptFold(t *testing.T) {
	at := func(seconds int) time.Time { return time.Date(2026, 12, 1, 18, 24, seconds, 0, time.UTC) }
	for _, tc := range []struct {
		name    string
		reports []PromptReport
		want    []int // the prompt index each report folds into
	}{
		{
			name: "hook and export of one prompt, by id",
			reports: []PromptReport{
				{ID: "p-1", Text: "fix it", TextHash: "h", Time: at(0)},
				{ID: "p-1", Text: "fix it", TextHash: "h", Time: at(6)},
			},
			want: []int{0, 0},
		},
		// A Claude Code release whose hook payload had no prompt_id: the hook's copy has none.
		{
			name: "keyless hook copy paired with the keyed export copy",
			reports: []PromptReport{
				{Text: "fix it", TextHash: "h", Time: at(0)},
				{ID: "p-1", Text: "fix it", TextHash: "h", Time: at(4)},
				{ID: "p-1", Text: "fix it", TextHash: "h", Time: at(30)}, // the session sync's copy
			},
			want: []int{0, 0, 0},
		},
		// The same words typed twice in quick succession are two prompts. Each keyless hook copy
		// pairs with one keyed export copy and no more.
		{
			name: "one prompt typed twice",
			reports: []PromptReport{
				{Text: "continue", TextHash: "c", Time: at(0)},
				{ID: "p-1", Text: "continue", TextHash: "c", Time: at(1)},
				{Text: "continue", TextHash: "c", Time: at(2)},
				{ID: "p-2", Text: "continue", TextHash: "c", Time: at(3)},
			},
			want: []int{0, 0, 1, 1},
		},
		{
			name: "a keyed prompt is not paired twice",
			reports: []PromptReport{
				{ID: "p-1", Text: "continue", TextHash: "c", Time: at(0)},
				{Text: "continue", TextHash: "c", Time: at(1)},
				{Text: "continue", TextHash: "c", Time: at(2)},
			},
			want: []int{0, 0, 1},
		},
		{
			name: "two keyless prompts",
			reports: []PromptReport{
				{Text: "fix it", Time: at(0)},
				{Text: "fix it", Time: at(1)},
			},
			want: []int{0, 1},
		},
		{
			name: "pairing outside the window",
			reports: []PromptReport{
				{Text: "fix it", Time: at(0)},
				{ID: "p-1", Text: "fix it", Time: at(11)},
			},
			want: []int{0, 1},
		},
		{
			name: "pairing with disagreeing texts",
			reports: []PromptReport{
				{Text: "fix it", TextHash: "h1", Time: at(0)},
				{ID: "p-1", Text: "ship it", TextHash: "h2", Time: at(1)},
			},
			want: []int{0, 1},
		},
		// A runtime that numbers its turns can reuse a number; the text tells the prompts apart.
		{
			name: "one id on two different prompts",
			reports: []PromptReport{
				{ID: "3", Text: "first", TextHash: "h1", Time: at(0)},
				{ID: "3", Text: "second", TextHash: "h2", Time: at(30)},
			},
			want: []int{0, 1},
		},
		// A copy without text contradicts nothing; the text it lacked is taken from the other.
		{
			name: "a copy that retained no text",
			reports: []PromptReport{
				{ID: "p-1", Time: at(0)},
				{ID: "p-1", Text: "fix it", TextHash: "h", Time: at(1)},
				{ID: "p-1", Text: "other", TextHash: "h2", Time: at(2)},
			},
			want: []int{0, 0, 1},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fold := NewPromptFold()
			seen := map[int]bool{}
			for i, report := range tc.reports {
				index, first := fold.Add(report)
				if index != tc.want[i] || first == seen[index] {
					t.Fatalf("report %d folded into %d (first %v), want %d (first %v)", i, index, first, tc.want[i], !seen[tc.want[i]])
				}
				seen[index] = true
			}
		})
	}
}
