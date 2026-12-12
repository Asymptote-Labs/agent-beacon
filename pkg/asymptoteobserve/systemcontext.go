package asymptoteobserve

import (
	"encoding/json"
	"strings"
)

// ContextPartLimit is the most text one gen_ai.system_instructions part holds: half the writer's
// per-string limit, so redaction that lengthens a part cannot push its end past the cut.
const ContextPartLimit = DefaultRawStringLimit / 2

// ContextBudget bounds the encoded size of the text one session.context event carries, under the
// writer's event limit with room for the rest of the event.
const ContextBudget = DefaultMaxEventBytes - 16*1024

// ApplyContext records on ev context a runtime put in front of the model on its own: texts in
// gen_ai.system_instructions, which rules read as e.gen_ai.system_instructions_text, and kind and
// source (SystemContext values) in system_context. The writer cuts every string it stores, so each
// text is split into parts no longer than ContextPartLimit and a rule sees all of it, not only its
// start. Each text is redacted whole before the split: the writer redacts each part on its own, and
// a secret cut across two parts would match no pattern in either. Text past ContextBudget is left
// out and content.truncated says so. Empty texts are skipped; with none left, ev is untouched and
// ApplyContext reports false.
//
// gen_ai.system_instructions is set, not merged, so what ev.GenAI already holds, such as a
// subagent's agent block, is kept.
func ApplyContext(ev *Event, kind, source string, texts []string) bool {
	var parts []interface{}
	kept := make([]string, 0, len(texts))
	truncated, budget := false, ContextBudget
	for _, text := range texts {
		if strings.TrimSpace(text) == "" {
			continue
		}
		kept = append(kept, text)
		if truncated {
			continue
		}
		for _, part := range splitContext(RedactString(text), ContextPartLimit) {
			cost := encodedLen(part)
			if cost > budget {
				truncated = true
				break
			}
			budget -= cost
			parts = append(parts, map[string]interface{}{"type": GenAIPartTypeText, "content": part})
		}
	}
	if len(parts) == 0 {
		return false
	}
	if ev.GenAI == nil {
		ev.GenAI = &GenAIInfo{}
	}
	ev.GenAI.SystemInstructions = parts
	ev.SystemContext = &SystemContextInfo{Kind: kind, Source: source}
	ev.Content = retainedContent(strings.Join(kept, "\n"), 0)
	ev.Content.Truncated = truncated
	return true
}

// ApplyAttachedMedia records on ev an image or document the person attached to a prompt, which
// the model reads on their authority but which is not what they typed: a session.context of kind
// SystemContextAttachedFile with the text the media carries (Media.Text) in
// gen_ai.system_instructions, as ApplyContext records it. Media with no text Beacon reads still
// gets the kind, so the event says the model was given it; its type, size and digest are the
// caller's to keep with the event's provenance (Media.Summary).
func ApplyAttachedMedia(ev *Event, source string, media Media) {
	if !ApplyContext(ev, SystemContextAttachedFile, source, []string{media.Text}) {
		ev.SystemContext = &SystemContextInfo{Kind: SystemContextAttachedFile, Source: source}
	}
}

// ContextCost is what text takes of ContextBudget when ApplyContext records it, so a caller can
// hold back for a later event the texts that would not fit in this one.
func ContextCost(text string) int {
	cost := 0
	for _, part := range splitContext(RedactString(text), ContextPartLimit) {
		cost += encodedLen(part)
	}
	return cost
}

// encodedLen is part's size in the written line. The writer encodes with json.Marshal, which writes
// each <, > and & as a six-byte escape, so markup can take more than half again its own length.
func encodedLen(part string) int {
	data, _ := json.Marshal(part)
	return len(data)
}

// splitContext cuts text into parts of at most limit bytes at line ends, so the parts joined with
// "\n", as rules read them, are the text again. A line longer than limit is the exception: it is
// cut at character boundaries into pieces that each start halfway into the one before. Rules read
// a "\n" at every cut, so a match that crossed a cut would be lost; with the overlap, any span of
// the line up to about limit/2 bytes is whole in one piece, wherever padding puts the cut.
func splitContext(text string, limit int) []string {
	var parts []string
	var part strings.Builder
	open := false
	flush := func() {
		if part.Len() > 0 {
			parts = append(parts, part.String())
		}
		part.Reset()
		open = false
	}
	for _, line := range strings.Split(text, "\n") {
		if open && part.Len()+1+len(line) > limit {
			flush()
		}
		for len(line) > limit {
			flush()
			head := TruncateUTF8(line, limit)
			parts = append(parts, head)
			line = line[len(TruncateUTF8(head, len(head)/2)):]
		}
		if open {
			part.WriteByte('\n')
		}
		part.WriteString(line)
		open = true
	}
	flush()
	return parts
}
