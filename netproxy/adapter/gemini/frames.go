package gemini

import (
	"bytes"
	"regexp"
	"unicode/utf8"
)

// Google's length-prefixed framing, used by StreamGenerate's answer and the processSession
// WebChannel's downlink:
//
//	)]}'
//	<len>\n<json><len>\n<json>...
//
// The anti-XSSI prefix is optional. Each length counts UTF-16 code units, JavaScript's
// String.length, from different places: StreamGenerate's (countNewline) from the newline after the
// digits, so it covers that newline and the JSON; the WebChannel's (countPayload) from after the
// newline, the JSON only. A buffer that stops starting with a length line is skipped forward to the
// next run of digits and a newline, so one bad frame never stalls the stream: compact JSON never
// holds a raw newline inside a string.
type lengthCount int

const (
	countNewline lengthCount = iota
	countPayload
)

const (
	xssiPrefix = ")]}'"
	// maxFrame bounds one frame, in code units.
	maxFrame = 8 << 20
)

var nextLength = regexp.MustCompile(`\d+\r?\n`)

// frames splits a framed stream into its JSON payloads as its pieces arrive.
type frames struct {
	count         lengthCount
	buf           []byte
	prefixChecked bool
}

// feed reads p and calls fn with each complete frame's payload, which fn must not keep. It returns
// how many frames it had to skip as unreadable.
func (f *frames) feed(p []byte, fn func([]byte)) (skipped int) {
	f.buf = append(f.buf, p...)
	if !f.prefixChecked {
		if len(f.buf) < len(xssiPrefix) && bytes.HasPrefix([]byte(xssiPrefix), f.buf) {
			return 0
		}
		f.buf = bytes.TrimPrefix(f.buf, []byte(xssiPrefix))
		f.prefixChecked = true
	}
	for {
		payload, ok, bad := f.next()
		if bad {
			skipped++
			continue
		}
		if !ok {
			return skipped
		}
		fn(payload)
	}
}

// next takes the next complete frame off the buffer. bad says text was skipped as unreadable; ok
// that a frame was taken.
func (f *frames) next() (payload []byte, ok, bad bool) {
	f.buf = bytes.TrimLeft(f.buf, " \t\r\n")
	if len(f.buf) == 0 {
		f.buf = f.buf[:0]
		return nil, false, false
	}
	digits := 0
	for digits < len(f.buf) && f.buf[digits] >= '0' && f.buf[digits] <= '9' {
		digits++
	}
	rest := f.buf[digits:]
	switch {
	case digits > 0 && len(rest) == 0, digits > 0 && len(rest) == 1 && rest[0] == '\r':
		return nil, false, false // the length line has not all arrived
	case digits == 0 || digits > 9 || !(rest[0] == '\n' || len(rest) > 1 && rest[0] == '\r' && rest[1] == '\n'):
		f.resync()
		return nil, false, true
	}
	units := 0
	for _, c := range f.buf[:digits] {
		units = units*10 + int(c-'0')
	}
	newline := 1
	if rest[0] == '\r' {
		newline = 2
	}
	if units > maxFrame {
		f.buf = f.buf[digits+newline:]
		return nil, false, true
	}
	start := digits + newline
	if f.count == countNewline {
		start = digits
	}
	end, complete := advance(f.buf[start:], units)
	if !complete {
		return nil, false, false
	}
	if end < 0 {
		// The count ends inside a character: the frame was miscounted.
		f.buf = f.buf[start:]
		f.resync()
		return nil, false, true
	}
	payload = f.buf[start : start+end]
	f.buf = f.buf[start+end:]
	return payload, true, false
}

// advance finds where n UTF-16 code units of b end, in bytes. complete is false when b holds fewer;
// end is -1 when the count ends between the two halves of a surrogate pair.
func advance(b []byte, n int) (end int, complete bool) {
	units := 0
	for end < len(b) && units < n {
		if !utf8.FullRune(b[end:]) {
			return 0, false
		}
		r, size := utf8.DecodeRune(b[end:])
		units++
		if r >= 0x10000 {
			units++
		}
		end += size
	}
	switch {
	case units < n:
		return 0, false
	case units > n:
		return -1, true
	}
	return end, true
}

// resync drops text up to the next length line, keeping trailing digits that may begin one. It
// always drops at least the first byte, so a buffer next found unreadable is shorter each time and
// feed's loop ends.
func (f *frames) resync() {
	if loc := nextLength.FindIndex(f.buf[1:]); loc != nil {
		f.buf = f.buf[1+loc[0]:]
		return
	}
	i := len(f.buf)
	for i > 1 && (f.buf[i-1] >= '0' && f.buf[i-1] <= '9' || f.buf[i-1] == '\r') {
		i--
	}
	f.buf = append(f.buf[:0], f.buf[i:]...)
}
