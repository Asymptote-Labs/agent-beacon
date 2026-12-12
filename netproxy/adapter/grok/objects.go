package grok

import "fmt"

// maxObject bounds one JSON object read from the stream.
const maxObject = 4 << 20

// jsonObjects splits a byte stream into top-level JSON objects, whether they are newline-delimited
// or concatenated. It ignores whitespace between objects.
type jsonObjects struct {
	buf      []byte
	depth    int
	inString bool
	escaped  bool
}

// Feed appends p and calls emit for each complete object. emit must not retain the slice.
func (j *jsonObjects) Feed(p []byte, emit func([]byte)) error {
	for _, b := range p {
		if j.depth == 0 {
			if b == '{' {
				j.buf = j.buf[:0]
				j.buf = append(j.buf, b)
				j.depth = 1
				j.inString = false
				j.escaped = false
			}
			continue
		}
		j.buf = append(j.buf, b)
		if len(j.buf) > maxObject {
			return fmt.Errorf("grok: JSON object over %d bytes", maxObject)
		}
		if j.inString {
			if j.escaped {
				j.escaped = false
			} else if b == '\\' {
				j.escaped = true
			} else if b == '"' {
				j.inString = false
			}
			continue
		}
		switch b {
		case '"':
			j.inString = true
		case '{', '[':
			j.depth++
		case '}', ']':
			j.depth--
			if j.depth == 0 {
				emit(j.buf)
				j.buf = j.buf[:0]
			}
		}
	}
	return nil
}

// Flush emits a trailing complete object if the buffer holds one (depth already zero). Incomplete
// trailing bytes are dropped: the stream ended mid-object.
func (j *jsonObjects) Flush(emit func([]byte)) {
	if j.depth == 0 && len(j.buf) > 0 {
		emit(j.buf)
		j.buf = j.buf[:0]
	}
}
