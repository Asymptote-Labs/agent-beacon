package asymptoteobserve

import (
	"strings"
	"time"
)

// PromptReport is one capture path's record of a user prompt: the runtime's id for the turn, the
// prompt text it retained, and when it was submitted.
//
// A runtime can report one prompt more than once. Claude Code does from its UserPromptSubmit hook
// and from its OTLP user_prompt log, and a session sync reads it again from the transcript. The
// readers that count prompts -- a shared trace's messages and the dashboard's session counts --
// recognize the copies through one rule, PromptFold, and the writer suppresses the copies that
// rule proves identical (samePromptByID) before they reach the log at all.
type PromptReport struct {
	// ID is prompt.id, "" when the capture path did not know it.
	ID string
	// Text is the retained prompt text and TextHash its content-marker hash, which every capture
	// path computes the same way over the redacted, untruncated text; either may be empty.
	Text     string
	TextHash string
	// Time is when the prompt was submitted; zero when unknown.
	Time time.Time
}

// PromptReportOf is event as a report of a user prompt.
func PromptReportOf(event Event) PromptReport {
	return factsFromEvent(&event).promptReport()
}

// promptPairWindow is how far apart a report that knows a prompt's id and one that does not may
// be to be paired. The hook and the export record the same submission within moments of each other.
const promptPairWindow = 10 * time.Second

// promptTextsAgree reports whether two reports could carry the same prompt text: equal content
// hashes when both have one, equal text when both have text, and otherwise yes -- a report that
// retained no text contradicts nothing.
func promptTextsAgree(a, b PromptReport) bool {
	if a.TextHash != "" && b.TextHash != "" {
		return a.TextHash == b.TextHash
	}
	at, bt := strings.TrimSpace(a.Text), strings.TrimSpace(b.Text)
	if at != "" && bt != "" {
		return at == bt
	}
	return true
}

// InjectedPromptBlock reports whether a text block of a Claude Code user message is context the
// runtime injected -- IDE context, a system reminder or instruction, local command output -- rather
// than text the user typed. A reader of the transcript drops these blocks so its copy of a prompt
// carries the text the hook and the OTLP export record, and promptTextsAgree can match them.
func InjectedPromptBlock(text string) bool {
	trimmed := strings.TrimSpace(text)
	return strings.HasPrefix(trimmed, "<ide_") ||
		strings.HasPrefix(trimmed, "<system-reminder>") ||
		strings.HasPrefix(trimmed, "<system_instruction>") ||
		strings.HasPrefix(trimmed, "<system-instruction>") ||
		strings.HasPrefix(trimmed, "<local-command-caveat>") ||
		strings.HasPrefix(trimmed, "<command-name>") ||
		strings.HasPrefix(trimmed, "<local-command-stdout>")
}

// samePromptByID reports whether two reports both name one prompt by the runtime's id. It is the
// part of PromptFold that needs no order and no memory, so it is the part the writer can apply to
// a candidate line against the log's tail.
//
// The texts have to agree as well. An id is only as unique as the runtime made it -- Kimi Code
// numbers its turns -- and two different prompts sharing a number would not share their text.
func samePromptByID(a, b PromptReport) bool {
	return a.ID != "" && a.ID == b.ID && promptTextsAgree(a, b)
}

// PromptFold recognizes the reports of one prompt among the prompt reports of a session, read in
// the order they were recorded. It is the one definition of "the same prompt" for every reader:
// the trace a session is shared as, and the dashboard's session list.
//
// Two reports are one prompt when
//
//   - both carry the runtime's prompt id, the ids are equal, and their texts agree; or
//   - exactly one of them carries an id (so they came from different capture paths), the other is
//     the newest prompt so far and has not been paired yet, they are within promptPairWindow of
//     each other, and their texts agree. This is what pairs the hook copy of a Claude Code prompt
//     from a release whose hook payload had no prompt_id with the export's copy, which has one.
//
// Two reports without an id are never one prompt: nothing says which turn either was.
type PromptFold struct {
	first []PromptReport
	byID  map[string]int
	// last is the index of the newest prompt, -1 before the first. lastKeyed says whether its first
	// report carried an id, and lastPaired whether a report from the other kind of path has been
	// paired with it already: one submission has one copy of each.
	last       int
	lastKeyed  bool
	lastPaired bool
}

// NewPromptFold starts a fold over one session's prompt reports.
func NewPromptFold() *PromptFold {
	return &PromptFold{byID: map[string]int{}, last: -1}
}

// Add folds in the next report. It returns the index of the prompt the report belongs to, counting
// from 0 in the order prompts were first reported, and whether this report is that prompt's first.
func (f *PromptFold) Add(r PromptReport) (index int, first bool) {
	if r.ID != "" {
		if i, ok := f.byID[r.ID]; ok && samePromptByID(f.first[i], r) {
			f.adopt(i, r)
			return i, false
		}
	}
	if i := f.last; i >= 0 && !f.lastPaired && f.lastKeyed != (r.ID != "") && f.withinPairWindow(f.first[i], r) && promptTextsAgree(f.first[i], r) {
		if r.ID != "" {
			f.byID[r.ID] = i
		}
		f.lastPaired = true
		f.adopt(i, r)
		return i, false
	}
	i := len(f.first)
	f.first = append(f.first, r)
	f.last, f.lastKeyed, f.lastPaired = i, r.ID != "", false
	if r.ID != "" {
		f.byID[r.ID] = i
	}
	return i, true
}

// Count is the number of distinct prompts folded so far.
func (f *PromptFold) Count() int {
	return len(f.first)
}

func (f *PromptFold) withinPairWindow(a, b PromptReport) bool {
	if a.Time.IsZero() || b.Time.IsZero() {
		return false
	}
	gap := b.Time.Sub(a.Time)
	if gap < 0 {
		gap = -gap
	}
	return gap <= promptPairWindow
}

// adopt fills in what the prompt's first report lacked from a later one, so later comparisons see
// the prompt as completely as any report described it.
func (f *PromptFold) adopt(i int, r PromptReport) {
	p := &f.first[i]
	if p.ID == "" {
		p.ID = r.ID
	}
	if p.TextHash == "" {
		p.TextHash = r.TextHash
	}
	if strings.TrimSpace(p.Text) == "" {
		p.Text = r.Text
	}
	if p.Time.IsZero() {
		p.Time = r.Time
	}
}
