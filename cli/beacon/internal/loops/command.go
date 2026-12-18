package loops

import "strings"

type commandIdentity struct {
	text    string
	literal bool
}

// identifyCommand compares a deliberately small subset of shell syntax by its
// literal argument vector. Everything else retains exact identity. It does not
// expand variables, execute a shell, or interpret pipes, redirects or scripts.
func identifyCommand(line string) commandIdentity {
	raw := commandIdentity{text: line}
	if len(line) > 4096 {
		return raw
	}
	remaining := strings.TrimLeft(line, " \t")
	end := strings.IndexAny(remaining, " \t")
	if end < 0 {
		end = len(remaining)
	}
	program := remaining[:end]
	if !literalProgram(program) {
		return raw
	}
	var key strings.Builder
	key.Grow(len(line) + 1)
	key.WriteString(program)
	remaining = remaining[end:]
	for remaining = strings.TrimLeft(remaining, " \t"); remaining != ""; remaining = strings.TrimLeft(remaining, " \t") {
		word, rest, ok := readLiteralArgument(remaining)
		if !ok {
			return raw
		}
		// Neither the program nor any decoded argument contains NUL, so an
		// empty argument and a space inside a quoted argument stay distinct.
		key.WriteByte(0)
		key.WriteString(word)
		remaining = rest
	}
	return commandIdentity{text: key.String(), literal: true}
}

func literalProgram(program string) bool {
	switch program {
	case "", "if", "then", "elif", "else", "fi", "for", "while", "until", "do", "done", "case", "esac", "in", "select", "function", "time", "coproc", "end", "begin", "switch":
		return false
	}
	for i := range len(program) {
		if !isLiteralByte(program[i]) {
			return false
		}
	}
	return true
}

func readLiteralArgument(text string) (word, rest string, ok bool) {
	if quote := text[0]; quote == '\'' || quote == '"' {
		end := strings.IndexByte(text[1:], quote) + 1
		if end == 0 || (end+1 < len(text) && text[end+1] != ' ' && text[end+1] != '\t') {
			return "", "", false
		}
		for i := 1; i < end; i++ {
			if !isLiteralByte(text[i]) && text[i] != ' ' && text[i] != '\t' {
				return "", "", false
			}
		}
		return text[1:end], text[end+1:], true
	}
	for i := range len(text) {
		if text[i] == ' ' || text[i] == '\t' {
			return text[:i], text[i:], true
		}
		if !isLiteralByte(text[i]) {
			return "", "", false
		}
	}
	return text, "", true
}

func isLiteralByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '/' || c == '.' || c == '_' || c == '-' || c == ':'
}
