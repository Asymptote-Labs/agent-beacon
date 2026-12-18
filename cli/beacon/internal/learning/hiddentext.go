package learning

import (
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/feedback"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// HiddenTextError reports a reviewed memory field holding a character a terminal does not
// show as itself, which could hide text from the person approving it.
type HiddenTextError struct {
	Field string
	Rune  rune
}

func (e *HiddenTextError) Error() string {
	return fmt.Sprintf("the memory's %s contains the invisible character %U, which could hide text from the review; pass --%s with the text you reviewed", e.Field, e.Rune, e.Field)
}

// checkReviewedMemory refuses a memory whose reviewed text a person could not read in full.
func checkReviewedMemory(memory asymptoteobserve.LearningMemoryV1) error {
	fields := []struct{ name, value string }{
		{"title", memory.Title},
		{"body", memory.Body},
		{"applicability", memory.Applicability},
		{"kind", memory.Kind},
	}
	for _, tag := range memory.Tags {
		fields = append(fields, struct{ name, value string }{"tag", tag})
	}
	for _, field := range fields {
		if i := feedback.HiddenTextAt(field.value); i >= 0 {
			r, _ := utf8.DecodeRuneInString(field.value[i:])
			return &HiddenTextError{Field: field.name, Rune: r}
		}
	}
	return nil
}

// stripHiddenText removes every character feedback.HiddenTextAt would refuse.
func stripHiddenText(value string) string {
	for {
		i := feedback.HiddenTextAt(value)
		if i < 0 {
			return value
		}
		_, size := utf8.DecodeRuneInString(value[i:])
		value = value[:i] + value[i+size:]
	}
}

// CheckSkillContent refuses a rendered skill holding text a terminal hides. Memory approved
// before approval checked its text can still hold it, and a skill is loaded by every agent in
// the project without anyone reading it in a terminal first.
func CheckSkillContent(content string) error {
	if i := feedback.HiddenTextAt(content); i >= 0 {
		r, _ := utf8.DecodeRuneInString(content[i:])
		line := strings.Count(content[:i], "\n") + 1
		return fmt.Errorf("the skill would contain the invisible character %U on line %d, which could hide text from a reviewer; approve a replacement memory without it and supersede this one", r, line)
	}
	return nil
}

// normalizeLineEndings reads Windows line endings as newlines. Memory approved by older
// releases can hold a body saved with CRLF, and that is the same lesson; a lone carriage
// return, which can overwrite a line on a terminal, is left for the hidden-text checks.
func normalizeLineEndings(value string) string {
	return strings.ReplaceAll(value, "\r\n", "\n")
}
