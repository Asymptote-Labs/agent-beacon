package asymptoteobserve

import "strings"

// FirstNonEmpty returns the first value that is not blank, trimmed, or "" when every value is.
//
// The value comes back trimmed because the callers pick identifiers, names and labels with it --
// session ids, tool names, models, reasons -- where surrounding space is an artifact of the source,
// and an untrimmed pick would make " s1" and "s1" two sessions. A caller choosing between bodies of
// text whose whitespace is content (a diff, a command's output) must not use it.
func FirstNonEmpty(values ...string) string {
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

// FirstNonBlank returns the first value that is not blank, as it is, or "" when every value is
// blank. It is FirstNonEmpty for a caller choosing between bodies of text -- a message, a tool's
// output, a diff -- whose surrounding whitespace is part of what the runtime wrote: a diff's
// trailing newline and an output's indentation are content, and trimming them would make the
// collector's copy of a call disagree with the hook's.
func FirstNonBlank(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}
