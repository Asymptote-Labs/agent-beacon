package gitlink

import "github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/shellcmd"

// IsParsedTestCommand reports whether one already-parsed command matches Beacon's default test
// commands or a custom test glob. It deliberately does not unwrap or parse another shell line.
func IsParsedTestCommand(command shellcmd.Command, custom []string) bool {
	words := parsedWords(command)
	return len(words) > 0 && (defaultTestCommand(words) || customTestCommand(words, custom))
}

// CommandOutcomeAttribution returns the line to parse, the one attributable command offset,
// and whether every top-level command is attributable. A lone command owns a known exit status.
// In an all-&& chain, a zero exit proves every command ran successfully;
// a non-zero exit does not identify which command stopped the chain. Other shell forms stay
// unknown.
//
// A lone literal sh/bash -c wrapper is judged as its script, exactly as VerifySession judges it.
// Callers must parse judged, not line, so offsets use the same coordinate system. Computing this
// once per recorded line also keeps every command in that line on one attribution decision.
func CommandOutcomeAttribution(line string, exitCode *int) (judged string, offset int, all bool) {
	judged = judgedLine(line)
	if exitCode == nil {
		return judged, -1, false
	}
	last, only := attributableTestOffset(judged)
	if only {
		return judged, last, false
	}
	if last >= 0 && *exitCode == 0 {
		return judged, last, true
	}
	return judged, -1, false
}
